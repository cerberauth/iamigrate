package appsource_test

import (
	"bytes"
	"context"
	"database/sql"
	"testing"

	"github.com/cerberauth/iamigrate/internal/hookstest"
	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// person returns a CMF user with a verified email.
func person(id, email string, edit ...func(*cmf.User)) cmf.User {
	u := cmf.User{CMFVersion: cmf.Version, SourceID: id, Emails: []cmf.Contact{{Value: email, Verified: true, Primary: true}}}
	for _, e := range edit {
		e(&u)
	}
	return u
}

// hashed gives a user a password, in any format iamigrate detects.
func hashed(t *testing.T, raw string) func(*cmf.User) {
	t.Helper()
	p, err := iamhash.Normalize(raw, iamhash.Hint{})
	require.NoError(t, err)
	return func(u *cmf.User) { u.Password = &p }
}

func blocked(u *cmf.User) { u.Blocked = true }

func linked(provider, subject string) func(*cmf.User) {
	return func(u *cmf.User) {
		u.LinkedIdentities = append(u.LinkedIdentities, cmf.LinkedIdentity{Kind: cmf.LinkFederated, Provider: provider, Subject: subject})
	}
}

func users(t *testing.T, all ...cmf.User) *cmf.Reader {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	for _, u := range all {
		require.NoError(t, w.WriteUser(u))
	}
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	return r
}

func target(t *testing.T, app, dsn string) *appsource.Target {
	t.Helper()
	c, err := appsource.NewTarget(app, appsource.TargetOptions{Driver: testDriver, DSN: dsn})
	require.NoError(t, err)
	assert.Equal(t, app, c.Name())
	return c
}

func importInto(t *testing.T, app, dsn string, m mapping.Mapping, upsert bool, all ...cmf.User) connector.ImportReport {
	t.Helper()
	report, err := target(t, app, dsn).Import(context.Background(), users(t, all...), m, connector.ImportOptions{Upsert: upsert})
	require.NoError(t, err)
	return report
}

// value reads one value of the database.
func value(t *testing.T, dsn, query string) string {
	t.Helper()
	db, err := sql.Open("sqlite", dsn)
	require.NoError(t, err)
	defer db.Close()
	var v sql.NullString
	require.NoError(t, db.QueryRow(query).Scan(&v), query)
	if !v.Valid {
		return "NULL"
	}
	return v.String
}

// rollback deletes users, and returns the report.
func rollback(t *testing.T, app, dsn string, dryRun bool, reqs ...connector.DeleteRequest) connector.RollbackReport {
	t.Helper()
	report, err := target(t, app, dsn).DeleteUsers(context.Background(), reqs, dryRun)
	require.NoError(t, err)
	return report
}

const deviseTable = `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, encrypted_password TEXT NOT NULL,
	confirmed_at TEXT, locked_at TEXT, provider TEXT, uid TEXT, plan TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`

func TestDeviseTarget(t *testing.T) {
	path := newDB(t, deviseTable)
	jane := person("auth0|1", "Jane@Example.com", hashed(t, bcryptPassword), linked("google-oauth2", "42"), linked("github", "7"))
	john := person("auth0|2", "john@example.com", blocked)
	john.Emails[0].Verified = false
	report := importInto(t, "devise", path, mapping.Mapping{Providers: map[string]string{"google-oauth2": "google"}}, false, jane, john)
	assert.Empty(t, report.Failed)
	assert.Equal(t, map[string]string{"auth0|1": "1", "auth0|2": "2"}, report.TargetIDs)
	assert.Equal(t, []string{"auth0|2"}, report.RequiresPasswordReset)
	assert.Equal(t, []connector.PendingLink{{SourceID: "auth0|1", Provider: "github", Subject: "7"}}, report.PendingLinks)
	assert.Equal(t, "google", value(t, path, "SELECT provider FROM users WHERE id = 1"))

	// What was written reads back the same.
	_, exported := export(t, "devise", path, appsource.ExportOptions{})
	assertPassword(t, exported["1"], "password")
	assert.Equal(t, "jane@example.com", exported["1"].Emails[0].Value)
	assert.True(t, exported["1"].Emails[0].Verified)
	assert.False(t, exported["1"].Blocked)
	assert.True(t, exported["2"].Blocked)
	assert.False(t, exported["2"].Emails[0].Verified)
	assert.Nil(t, exported["2"].Password)
}

func TestTargetExistingUsers(t *testing.T) {
	path := newDB(t, deviseTable, `INSERT INTO users VALUES (9, 'jane@example.com', 'old', NULL, NULL, NULL, NULL, 'pro', '2020-01-01', '2020-01-01')`)
	jane := person("1", "jane@example.com")
	report := importInto(t, "devise", path, mapping.Mapping{}, false, jane, person("2", "john@example.com"))
	require.Len(t, report.Failed, 1)
	assert.Equal(t, appsource.UserExistsCode, report.Failed[0].Code)
	assert.True(t, target(t, "devise", path).IsConflict(report.Failed[0]))
	assert.Equal(t, []string{"2"}, report.Succeeded)

	// An upsert keeps what the file doesn't have: the password, the plan.
	report = importInto(t, "devise", path, mapping.Mapping{}, true, jane)
	assert.Equal(t, []string{"1"}, report.Upserted)
	assert.Equal(t, "9", report.TargetIDs["1"])
	assert.Equal(t, "old", value(t, path, "SELECT encrypted_password FROM users WHERE id = 9"))
	assert.Equal(t, "pro", value(t, path, "SELECT plan FROM users WHERE id = 9"))
	assert.Equal(t, "2020-01-01", value(t, path, "SELECT created_at FROM users WHERE id = 9"))
	assert.Equal(t, "NULL", value(t, path, "SELECT confirmed_at FROM users WHERE id = 9"))
	importInto(t, "devise", path, mapping.Mapping{}, true, person("1", "jane@example.com", hashed(t, bcryptPassword)))
	assert.Equal(t, bcryptPassword, value(t, path, "SELECT encrypted_password FROM users WHERE id = 9"))
}

func TestTargetFields(t *testing.T) {
	path := newDB(t, deviseTable)
	m := mapping.Mapping{TargetFields: []mapping.TargetField{{CMF: "app_metadata.plan", Target: "columns.plan", Default: "free"}}}
	paying := person("1", "jane@example.com", func(u *cmf.User) { u.AppMetadata = map[string]any{"plan": "pro"} })
	report := importInto(t, "devise", path, m, false, paying, person("2", "john@example.com"))
	assert.Empty(t, report.Failed)
	assert.Equal(t, "pro", value(t, path, "SELECT plan FROM users WHERE id = 1"))
	assert.Equal(t, "free", value(t, path, "SELECT plan FROM users WHERE id = 2"))

	c := target(t, "devise", path)
	for _, bad := range []string{"plan", "columns.id", "columns.a b", "columns.a.b"} {
		assert.Error(t, c.CheckTargetField(bad), bad)
	}
	m.TargetFields[0].Target = "columns.nope"
	_, err := c.Import(context.Background(), users(t, paying), m, connector.ImportOptions{})
	assert.ErrorContains(t, err, `has no column "nope"`)
}

func TestTargetFailuresLeaveNothing(t *testing.T) {
	// No column tells a blocked user, and the database refuses a name.
	path := newDB(t, `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT CHECK (email <> 'bad@example.com'), encrypted_password TEXT)`)
	report := importInto(t, "devise", path, mapping.Mapping{}, false,
		person("1", "blocked@example.com", blocked),
		person("2", "bad@example.com"),
		person("3", "argon@example.com", hashed(t, argon2Hash("password"))),
		cmf.User{CMFVersion: cmf.Version, SourceID: "4", Username: "nomail"},
		person("5", "good@example.com"))
	codes := map[string]string{}
	for _, f := range report.Failed {
		codes[f.SourceID] = f.Code
	}
	assert.Equal(t, map[string]string{"1": "TRANSLATION_ERROR", "2": "DATABASE_ERROR", "3": "TRANSLATION_ERROR", "4": "TRANSLATION_ERROR"}, codes)
	assert.Equal(t, []string{"5"}, report.Succeeded)
	assert.Equal(t, "1", value(t, path, "SELECT COUNT(*) FROM users"))
}

func TestTargetVerifyAndRollback(t *testing.T) {
	path := newDB(t, deviseTable)
	jane, john := person("1", "jane@example.com"), person("2", "john@example.com")
	importInto(t, "devise", path, mapping.Mapping{}, false, jane, john)

	john.Blocked = true
	diff, err := target(t, "devise", path).Verify(context.Background(),
		users(t, jane, john, person("3", "gone@example.com"), cmf.User{CMFVersion: cmf.Version, SourceID: "4"}))
	require.NoError(t, err)
	assert.Equal(t, 2, diff.TargetCount)
	assert.Equal(t, []string{"3"}, diff.MissingInTarget)
	assert.Equal(t, []string{"4"}, diff.NoIdentifier)
	assert.Equal(t, []connector.DriftEntry{{SourceID: "2", Fields: []string{"blocked"}}}, diff.AttributeDrift)

	reqs := []connector.DeleteRequest{{User: jane, TargetID: "1"}, {User: john}, {User: person("3", "gone@example.com")}, {User: cmf.User{SourceID: "4"}}}
	dry := rollback(t, "devise", path, true, reqs...)
	assert.Len(t, dry.Deleted, 2)
	assert.Equal(t, "2", value(t, path, "SELECT COUNT(*) FROM users"))
	done := rollback(t, "devise", path, false, reqs...)
	assert.Equal(t, dry.Deleted, done.Deleted)
	assert.Equal(t, []string{"3"}, done.NotFound)
	assert.Equal(t, []string{"4"}, done.NoIdentifier)
	assert.Equal(t, "0", value(t, path, "SELECT COUNT(*) FROM users"))
}

func TestTargetPayloadHook(t *testing.T) {
	path := newDB(t, deviseTable)
	d, _ := hookstest.Dispatcher(t, 10, func(_, key string, item map[string]any) any {
		row := item["payload"].(map[string]any)
		columns := row["columns"].(map[string]any)
		if key == "2" {
			columns["id"] = 5
			return map[string]any{"payload": row}
		}
		columns["email"], columns["plan"] = "hook@example.com", "pro"
		delete(columns, "confirmed_at")
		return map[string]any{"payload": row}
	}, "")
	m := mapping.Mapping{Strategies: map[string]mapping.StrategyRef{"import.payload": {Handler: "h"}}}
	report, err := target(t, "devise", path).Import(hooks.WithDispatcher(context.Background(), d),
		users(t, person("1", "jane@example.com"), person("2", "john@example.com")), m, connector.ImportOptions{})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"1": "1"}, report.TargetIDs)
	require.Len(t, report.Failed, 1)
	assert.Equal(t, "hook@example.com", value(t, path, "SELECT email FROM users"))
	assert.Equal(t, "pro", value(t, path, "SELECT plan FROM users"))
	assert.Equal(t, "NULL", value(t, path, "SELECT confirmed_at FROM users"))
}

func TestTargetOptionErrors(t *testing.T) {
	for want, o := range map[string]appsource.TargetOptions{
		"has no table":   {Tables: map[string]string{"nope": "x"}},
		"--table:":       {Tables: map[string]string{"users": "x; DROP"}},
		"--table-prefix": {TablePrefix: "a b"},
	} {
		_, err := appsource.NewTarget("devise", o)
		assert.ErrorContains(t, err, want)
	}
	_, err := appsource.NewTarget("nope", appsource.TargetOptions{})
	assert.ErrorContains(t, err, "can't be imported into")
	assert.True(t, appsource.HasTarget("devise"))
	assert.Contains(t, appsource.TargetNames(), "devise")

	// Tables under other names, and none.
	path := newDB(t, `CREATE TABLE app_members (id TEXT, email TEXT, encrypted_password TEXT)`)
	c, err := appsource.NewTarget("devise", appsource.TargetOptions{
		Driver: testDriver, DSN: path, TablePrefix: "app_", Tables: map[string]string{"users": "members"},
	})
	require.NoError(t, err)
	report, err := c.Import(context.Background(), users(t, person("u1", "jane@example.com")), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	assert.Equal(t, "u1", report.TargetIDs["u1"])
	_, err = target(t, "devise", path).Verify(context.Background(), users(t))
	assert.ErrorContains(t, err, "--table")
	_, err = target(t, "devise", path).DeleteUsers(context.Background(), nil, false)
	assert.ErrorContains(t, err, "--table")
}

func TestTargetUUIDs(t *testing.T) {
	path := newDB(t, `CREATE TABLE users (id UUID, email TEXT, encrypted_password TEXT)`)
	id := "0b6f7c1e-4a57-4a35-9d3c-6a3d9a4a7c11"
	assigned := person("3", "c@example.com", func(u *cmf.User) { u.TargetIDs = map[string]string{"devise": "nope"} })
	report := importInto(t, "devise", path, mapping.Mapping{}, false, person(id, "a@example.com"), person("auth0|2", "b@example.com"), assigned)
	assert.Equal(t, id, report.TargetIDs[id])
	assert.Len(t, report.TargetIDs["auth0|2"], len(id))
	require.Len(t, report.Failed, 1)
	assert.Contains(t, report.Failed[0].Message, "not a UUID")
}

func TestTargetValidate(t *testing.T) {
	c := target(t, "devise", "")
	assert.Empty(t, c.ValidateUser(person("1", "jane@example.com", hashed(t, bcryptPassword))))
	bad := cmf.User{SourceID: "1", Password: &cmf.Password{Algorithm: cmf.AlgBcrypt, Portable: true, Hash: cmf.HashValue{Value: "$2x$short"}}}
	assert.Len(t, c.ValidateUser(bad), 2)
}
