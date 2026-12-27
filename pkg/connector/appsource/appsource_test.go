package appsource_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"path/filepath"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	_ "github.com/cerberauth/iamigrate/pkg/connector/sqlsource/sqlite"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bcryptPassword is the bcrypt hash of "password".
const bcryptPassword = "$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi"

// testDriver is the engine the tests run against.
var testDriver = "sqlite"

// newDB creates a database with the statements run in it, and returns its
// DSN.
var newDB = func(t *testing.T, statements ...string) string {
	t.Helper()
	// Nothing is to outlive a crash: don't wait for the disk.
	path := filepath.Join(t.TempDir(), "app.db") + "?_pragma=synchronous(off)"
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	defer db.Close()
	for _, s := range statements {
		_, err := db.Exec(s)
		require.NoError(t, err, s)
	}
	return path
}

// export runs the application's export over the database at path, and returns
// its users by source ID.
func export(t *testing.T, app, path string, opts appsource.ExportOptions) (connector.Manifest, map[string]cmf.User) {
	t.Helper()
	opts.Driver, opts.DSN = testDriver, path
	c, err := appsource.New(app)
	require.NoError(t, err)
	assert.Equal(t, app, c.Name())
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	m, err := c.Export(context.Background(), w, opts)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	assert.Empty(t, m.SkippedRecords)
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	users := map[string]cmf.User{}
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			return m, users
		}
		require.NoError(t, err)
		assert.Equal(t, app, u.Provenance.SourceConnector)
		users[u.SourceID] = u
	}
}

// assertPassword checks that u's exported password verifies the cleartext.
func assertPassword(t *testing.T, u cmf.User, cleartext string) {
	t.Helper()
	require.NotNil(t, u.Password, u.SourceID)
	ok, err := iamhash.Verify(*u.Password, cleartext)
	require.NoError(t, err, u.SourceID)
	assert.True(t, ok, "%s: password doesn't verify", u.SourceID)
}

// assertReset checks that u's password is kept, but as not portable.
func assertReset(t *testing.T, u cmf.User, alg cmf.Algorithm) {
	t.Helper()
	require.NotNil(t, u.Password, u.SourceID)
	assert.False(t, u.Password.Portable, u.SourceID)
	assert.Equal(t, alg, u.Password.Algorithm, u.SourceID)
}

func TestExportOptionErrors(t *testing.T) {
	_, err := appsource.New("nope")
	assert.ErrorContains(t, err, "unknown application")
	c, err := appsource.New("drupal")
	require.NoError(t, err)
	_, err = c.Export(context.Background(), nil, nil)
	assert.ErrorContains(t, err, "requires appsource.ExportOptions")
	prefix := "x; DROP TABLE users"
	_, err = c.Export(context.Background(), nil, appsource.ExportOptions{TablePrefix: &prefix})
	assert.ErrorContains(t, err, "--table-prefix")
	_, err = c.Export(context.Background(), cmf.NewPlainWriter(io.Discard), appsource.ExportOptions{Driver: "nope"})
	assert.ErrorContains(t, err, "drupal: sql: unknown driver")
}

func TestDialectQuoting(t *testing.T) {
	for driver, want := range map[string]string{
		"mysql": "`p_users`", "sqlserver": "[p_users]", "postgres": `"p_users"`, "sqlite": `"p_users"`,
	} {
		assert.Equal(t, want, appsource.Dialect{Driver: driver, Prefix: "p_"}.Table("users"))
	}
}

func drupalUsers(t *testing.T, passwords ...string) string {
	t.Helper()
	statements := []string{`CREATE TABLE users_field_data (uid INTEGER, name TEXT, mail TEXT, pass TEXT, status INTEGER,
		preferred_langcode TEXT, access INTEGER, default_langcode INTEGER)`}
	for i, p := range passwords {
		statements = append(statements, fmt.Sprintf(`INSERT INTO users_field_data VALUES (%d, 'u%d', 'u%d@example.com', '%s', 1, '', 0, 1)`, i+1, i+1, i+1, p))
	}
	return newDB(t, statements...)
}

func TestMappedSourceIDKeepsPasswords(t *testing.T) {
	m := mapping.Mapping{Fields: []mapping.FieldMapping{{Source: "email", CMF: "source_id"}}}
	manifest, users := export(t, "drupal", drupalUsers(t, bcryptPassword, "$S$DabcdefghIJKLMNOPQRSTUVWXYZ0123456789abcdefghij"), appsource.ExportOptions{Mapping: m})
	assertPassword(t, users["u1@example.com"], "password")
	assert.Nil(t, users["u1@example.com"].AppMetadata)
	assert.Equal(t, []string{"u2@example.com"}, manifest.RequiresPasswordReset)
}

func TestCleartextIsNeverExported(t *testing.T) {
	m, users := export(t, "drupal", drupalUsers(t, "hunter2", "$ecret", "a long pass phrase nobody would ever guess"), appsource.ExportOptions{})
	assert.Equal(t, []string{"1", "2", "3"}, m.RequiresPasswordReset)
	for _, u := range users {
		assert.Nil(t, u.Password, u.SourceID)
	}
}
