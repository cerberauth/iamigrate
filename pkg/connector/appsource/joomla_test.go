package appsource_test

import (
	"crypto/md5" //nolint:gosec // the hashes Joomla stores
	"encoding/hex"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s)) //nolint:gosec // the hashes under test
	return hex.EncodeToString(sum[:])
}

func TestJoomla(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE ab1_users (id INTEGER, name TEXT, username TEXT, email TEXT, password TEXT, block INTEGER, activation TEXT)`,
		`INSERT INTO ab1_users VALUES (1, 'Jane Doe', 'jane', 'jane@example.com', '`+bcryptPassword+`', 0, '')`,
		`INSERT INTO ab1_users VALUES (2, 'Salted', 'salted', 'salted@example.com', '`+md5Hex("passwordNaCl")+`:NaCl', 1, 'token')`,
		`INSERT INTO ab1_users VALUES (3, 'Plain', 'plain', 'plain@example.com', '`+md5Hex("password")+`', 0, 'reset')`,
		`INSERT INTO ab1_users VALUES (4, 'Old', 'old', 'old@example.com', '$P$Babcdefghijklmnopqrstuvwxyz01234', 0, '')`,
	)
	prefix := "ab1_"
	m, users := export(t, "joomla", path, appsource.ExportOptions{TablePrefix: &prefix})

	assert.Equal(t, []string{"4"}, m.RequiresPasswordReset)
	assert.Equal(t, "Jane Doe", users["1"].Profile.Name)
	assertPassword(t, users["1"], "password")
	assertPassword(t, users["2"], "password")
	assertPassword(t, users["3"], "password")
	assert.True(t, users["2"].Blocked)
	assert.False(t, users["2"].Emails[0].Verified)
	assert.True(t, users["3"].Emails[0].Verified)
	assertReset(t, users["4"], cmf.AlgMD5)
}

func TestJoomlaRequiresPrefix(t *testing.T) {
	c, err := appsource.New("joomla")
	assert.NoError(t, err)
	_, err = c.Export(t.Context(), nil, appsource.ExportOptions{Driver: "sqlite"})
	assert.ErrorContains(t, err, "--table-prefix is required")
}
