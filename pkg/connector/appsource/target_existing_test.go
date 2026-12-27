package appsource_test

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/internal/hookstest"
	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
	"github.com/cerberauth/iamigrate/pkg/strategy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// membersTable is a Devise users table with every column the import knows.
const membersTable = `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, encrypted_password TEXT NOT NULL DEFAULT '',
	username TEXT, name TEXT, first_name TEXT, confirmed_at TEXT, locked_at TEXT, deleted_at TEXT, provider TEXT, uid TEXT)`

var google = mapping.Mapping{Providers: map[string]string{"google": "google"}}

func failure(t *testing.T, report connector.ImportReport) connector.ImportError {
	t.Helper()
	require.Len(t, report.Failed, 1)
	return report.Failed[0]
}

func TestUpsertKeepsWhatTheFileDoesNotHave(t *testing.T) {
	path := newDB(t, membersTable, `INSERT INTO users VALUES (9, 'jane@example.com', 'old', 'jane', 'Jane Doe', 'Jane', '2020-01-01', NULL, NULL, 'google', '1')`)
	jane := person("1", "jane@example.com", linked("google", "2"))
	jane.Emails[0].Verified = false
	report := importInto(t, "devise", path, google, true, jane)
	assert.Equal(t, []string{"1"}, report.Upserted)
	assert.Equal(t, "old|jane|Jane Doe|Jane|2020-01-01|google|1",
		value(t, path, "SELECT encrypted_password || '|' || username || '|' || name || '|' || first_name || '|' || confirmed_at || '|' || provider || '|' || uid FROM users"))
	// They sign in as before: nothing to reset, and the login that has no
	// place is still to link.
	assert.Empty(t, report.RequiresPasswordReset)
	assert.Equal(t, []connector.PendingLink{{SourceID: "1", Provider: "google", Subject: "2"}}, report.PendingLinks)

	jane.Profile.Name, jane.Username = "Jane Smith", "smith"
	importInto(t, "devise", path, google, true, jane)
	assert.Equal(t, "Jane Smith|smith", value(t, path, "SELECT name || '|' || username FROM users"))
}

func TestUpsertNeverLetsABlockedUserIn(t *testing.T) {
	path := newDB(t, membersTable,
		`INSERT INTO users (id, email, locked_at) VALUES (1, 'locked@example.com', '2020-01-01')`,
		`INSERT INTO users (id, email, deleted_at) VALUES (2, 'deleted@example.com', '2020-01-01')`,
		`INSERT INTO users (id, email) VALUES (3, 'active@example.com')`)
	importInto(t, "devise", path, mapping.Mapping{}, true, person("a", "locked@example.com"), person("b", "deleted@example.com"), person("c", "active@example.com", blocked))
	assert.Equal(t, "2020-01-01", value(t, path, "SELECT locked_at FROM users WHERE id = 1"))
	assert.Equal(t, "2020-01-01", value(t, path, "SELECT deleted_at FROM users WHERE id = 2"))
	assert.NotEqual(t, "NULL", value(t, path, "SELECT locked_at FROM users WHERE id = 3"))

	path = newDB(t, `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, encrypted_password TEXT, deleted_at TEXT)`,
		`INSERT INTO users VALUES (2, 'deleted@example.com', '', '2020-01-01')`)
	importInto(t, "devise", path, mapping.Mapping{}, true, person("b", "deleted@example.com"))
	assert.Equal(t, "2020-01-01", value(t, path, "SELECT deleted_at FROM users"))
}

// Someone may have signed up with an email that isn't theirs: confirming it
// would let them in with the password they chose.
func TestUpsertConfirmsNoEmailUnderAnUnknownPassword(t *testing.T) {
	path := newDB(t, membersTable,
		`INSERT INTO users (id, email, encrypted_password) VALUES (1, 'squatted@example.com', 'theirs')`,
		`INSERT INTO users (id, email, encrypted_password) VALUES (2, 'replaced@example.com', 'theirs')`,
		`INSERT INTO users (id, email) VALUES (3, 'none@example.com')`)
	importInto(t, "devise", path, mapping.Mapping{}, true,
		person("a", "squatted@example.com"), person("b", "replaced@example.com", hashed(t, bcryptPassword)), person("c", "none@example.com"))
	assert.Equal(t, "NULL", value(t, path, "SELECT confirmed_at FROM users WHERE id = 1"))
	assert.NotEqual(t, "NULL", value(t, path, "SELECT confirmed_at FROM users WHERE id = 2"))
	assert.NotEqual(t, "NULL", value(t, path, "SELECT confirmed_at FROM users WHERE id = 3"))
}

func TestFederatedLoginOfSomeoneElse(t *testing.T) {
	path := newDB(t, membersTable, `INSERT INTO users (id, email, provider, uid) VALUES (1, 'jane@example.com', 'google', '42')`)
	report := importInto(t, "devise", path, google, false, person("b", "thief@example.com", linked("google", "42")))
	assert.Contains(t, failure(t, report).Message, "already linked to the user 1")
	assert.Equal(t, "1", value(t, path, "SELECT COUNT(*) FROM users"))
	report = importInto(t, "devise", path, google, true, person("a", "jane@example.com", linked("google", "42")))
	assert.Empty(t, report.Failed)
	assert.Empty(t, report.PendingLinks)
}

func TestExistingUserInAnotherCase(t *testing.T) {
	path := newDB(t, membersTable, `INSERT INTO users (id, email) VALUES (1, 'Jane@Example.com')`)
	jane := person("a", "jane@example.com")
	report := importInto(t, "devise", path, mapping.Mapping{}, false, jane)
	assert.Equal(t, appsource.UserExistsCode, failure(t, report).Code)
	report = importInto(t, "devise", path, mapping.Mapping{}, true, jane)
	assert.Equal(t, "1", report.TargetIDs["a"])
	// The case they sign in with is kept.
	assert.Equal(t, "Jane@Example.com", value(t, path, "SELECT email FROM users"))
	diff, err := target(t, "devise", path).Verify(context.Background(), users(t, jane))
	require.NoError(t, err)
	assert.Empty(t, diff.MissingInTarget)
	assert.Empty(t, diff.AttributeDrift)
}

func TestTwoUsersOfTheFileAreNeverMerged(t *testing.T) {
	path := newDB(t, membersTable)
	report := importInto(t, "devise", path, mapping.Mapping{}, true,
		person("a", "jane@example.com", hashed(t, bcryptPassword)), person("b", "Jane@example.com", hashed(t, strings.Replace(bcryptPassword, "$10$", "$11$", 1))))
	f := failure(t, report)
	assert.Equal(t, "b", f.SourceID)
	assert.Equal(t, appsource.UserExistsCode, f.Code)
	assert.Equal(t, bcryptPassword, value(t, path, "SELECT encrypted_password FROM users"))
}

func TestNumbersOfTwoSystemsAreNotTheSameUser(t *testing.T) {
	const table = `CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, encrypted_password TEXT)`
	path := newDB(t, table, `INSERT INTO users VALUES ('7', 'jane@example.com', 'hers')`)
	john := person("7", "john@example.com", hashed(t, bcryptPassword))
	assert.Contains(t, failure(t, importInto(t, "devise", path, mapping.Mapping{}, true, john)).Message, "another user")
	assert.Equal(t, "jane@example.com|hers", value(t, path, "SELECT email || '|' || encrypted_password FROM users"))

	// An ID the mapping assigned is this user's own, whatever it looks like.
	john.TargetIDs = map[string]string{"devise": "7"}
	assert.Equal(t, []string{"7"}, importInto(t, "devise", path, mapping.Mapping{}, true, john).Upserted)
}

func TestNoUserWithoutAKey(t *testing.T) {
	path := newDB(t, membersTable, `INSERT INTO users (id, email, encrypted_password) VALUES (1, '', 'hers')`)
	d, _ := hookstest.Dispatcher(t, 10, func(_, key string, item map[string]any) any {
		row := item["payload"].(map[string]any)
		if key == "a" {
			row["columns"].(map[string]any)["email"] = ""
		} else {
			delete(row["columns"].(map[string]any), "email")
		}
		return map[string]any{"payload": row}
	}, "")
	m := mapping.Mapping{Strategies: map[string]mapping.StrategyRef{"import.payload": {Handler: "h"}}}
	report, err := target(t, "devise", path).Import(hooks.WithDispatcher(context.Background(), d),
		users(t, person("a", "a@example.com", hashed(t, bcryptPassword)), person("b", "b@example.com")), m, connector.ImportOptions{Upsert: true})
	require.NoError(t, err)
	assert.Len(t, report.Failed, 2)
	assert.Equal(t, "1|hers", value(t, path, "SELECT COUNT(*) || '|' || MAX(encrypted_password) FROM users"))
}

func TestTargetFieldsNameTheirOwnColumn(t *testing.T) {
	path := newDB(t, `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, encrypted_password TEXT, planname TEXT, plan_name TEXT, confirmed_at TEXT)`,
		`INSERT INTO users VALUES (1, 'jane@example.com', '', 'a', 'b', NULL)`)
	c := target(t, "devise", path)
	for _, id := range []string{"columns._id", "columns.I_D"} {
		assert.Error(t, c.CheckTargetField(id), id)
	}
	m := mapping.Mapping{TargetFields: []mapping.TargetField{
		{CMF: "app_metadata.plan", Target: "columns.planname"}, {CMF: "app_metadata.since", Target: "columns.confirmed_at"},
	}}
	jane := person("a", "jane@example.com", hashed(t, bcryptPassword), func(u *cmf.User) { u.AppMetadata = map[string]any{"plan": "pro", "since": "2021-01-01"} })
	assert.Empty(t, importInto(t, "devise", path, m, true, jane).Failed)
	assert.Equal(t, "pro|b|2021-01-01", value(t, path, "SELECT planname || '|' || plan_name || '|' || confirmed_at FROM users"))
}

func TestMalformedBcryptIsRefused(t *testing.T) {
	c := target(t, "devise", "")
	for _, h := range []string{
		"$2y$99$" + bcryptPassword[7:], "$2y$1x$" + bcryptPassword[7:], bcryptPassword[:59] + "!", "$2y$10+" + bcryptPassword[7:],
	} {
		u := person("a", "a@example.com")
		u.Password = &cmf.Password{Algorithm: cmf.AlgBcrypt, Portable: true, Hash: cmf.HashValue{Value: h}}
		assert.Len(t, c.ValidateUser(u), 1, h)
	}
}

func TestVerifyLookupIdentifierInAnyCase(t *testing.T) {
	path := newDB(t, membersTable, `INSERT INTO users (id, email) VALUES (1, 'jane@example.com')`)
	d, _ := hookstest.Dispatcher(t, 10, func(string, string, map[string]any) any {
		return map[string]any{"identifier": " Jane@Example.com"}
	}, "")
	m := mapping.Mapping{Strategies: map[string]mapping.StrategyRef{strategy.VerifyLookup: {Handler: "h"}}}
	ctx := reconcile.WithOptions(hooks.WithDispatcher(context.Background(), d), reconcile.Options{Mapping: m})
	diff, err := target(t, "devise", path).Verify(ctx, users(t, person("a", "jane@example.com")))
	require.NoError(t, err)
	assert.Empty(t, diff.MissingInTarget)
}

func TestRollbackLeavesWhoeverHasTheNumberNow(t *testing.T) {
	path := newDB(t, membersTable, `INSERT INTO users (id, email) VALUES (1, 'someone@example.com')`)
	report := rollback(t, "devise", path, false, connector.DeleteRequest{User: person("a", "jane@example.com"), TargetID: "1"})
	assert.Empty(t, report.Deleted)
	require.Len(t, report.Failed, 1)
	assert.Contains(t, report.Failed[0].Message, "another user")
	assert.Equal(t, "1", value(t, path, "SELECT COUNT(*) FROM users"))
}

func TestRollbackIsRefusedWhereTheUserIsReferredTo(t *testing.T) {
	path := newDB(t, membersTable, `CREATE TABLE posts (user_id INTEGER REFERENCES users (id))`,
		`INSERT INTO users (id, email) VALUES (1, 'jane@example.com')`, `INSERT INTO posts VALUES (1)`)
	report := rollback(t, "devise", path, false, connector.DeleteRequest{User: person("a", "jane@example.com"), TargetID: "1"})
	assert.Len(t, report.Failed, 1)
	assert.Equal(t, "1", value(t, path, "SELECT COUNT(*) FROM users"))
}

func TestInterruptedImportReportsWhoIsIn(t *testing.T) {
	path := newDB(t, membersTable)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	d, _ := hookstest.Dispatcher(t, 1, func(_, _ string, item map[string]any) any {
		if calls++; calls == 2 {
			cancel()
		}
		return map[string]any{"payload": item["payload"]}
	}, "")
	m := mapping.Mapping{Strategies: map[string]mapping.StrategyRef{"import.payload": {Handler: "h"}}}
	all := []cmf.User{}
	for i := range 220 {
		all = append(all, person(strings.Repeat("x", i+1), strings.Repeat("x", i+1)+"@example.com"))
	}
	report, err := target(t, "devise", path).Import(hooks.WithDispatcher(ctx, d), users(t, all...), m, connector.ImportOptions{})
	require.Error(t, err)
	assert.Len(t, report.TargetIDs, len(report.Succeeded))
	assert.Equal(t, value(t, path, "SELECT COUNT(*) FROM users"), value(t, path, "SELECT "+strconv.Itoa(len(report.Succeeded))))
	again := importInto(t, "devise", path, mapping.Mapping{}, false, all...)
	assert.Len(t, again.Failed, len(report.Succeeded))
	assert.Len(t, again.Succeeded, len(all)-len(report.Succeeded))
}
