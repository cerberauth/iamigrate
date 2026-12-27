package appsource_test

import (
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/assert"
)

func TestLaravel(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE users (id INTEGER, name TEXT, email TEXT, email_verified_at TEXT, password TEXT, deleted_at TEXT)`,
		`INSERT INTO users VALUES (1, 'Jane Doe', 'jane@example.com', '2024-01-01', '`+bcryptPassword+`', NULL)`,
		`INSERT INTO users VALUES (2, 'John', 'john@example.com', NULL, '`+argon2Hash("password")+`', '2024-01-02')`,
	)
	m, users := export(t, "laravel", path, appsource.ExportOptions{})
	assert.Empty(t, m.RequiresPasswordReset)
	assert.Equal(t, "Jane Doe", users["1"].Profile.Name)
	assertPassword(t, users["1"], "password")
	assertPassword(t, users["2"], "password")
	assert.True(t, users["2"].Blocked)
	assert.False(t, users["2"].Emails[0].Verified)
}

func TestLaravelTarget(t *testing.T) {
	path := newDB(t, `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, email_verified_at TEXT,
		password TEXT NOT NULL, created_at TEXT, updated_at TEXT, deleted_at TEXT)`)
	jane := person("a", "Jane@example.com", hashed(t, strings.Replace(bcryptPassword, "$2y$", "$2b$", 1)), linked("google", "42"))
	john := person("b", "john@example.com", hashed(t, argon2Hash("password")), blocked, func(u *cmf.User) {
		u.Profile.GivenName, u.Profile.FamilyName = "John", "Doe"
	})
	m := mapping.Mapping{Providers: map[string]string{"google": "google"}}
	report := importInto(t, "laravel", path, m, false, jane, john, person("c", "none@example.com"))
	assert.Empty(t, report.Failed)
	assert.Equal(t, []string{"c"}, report.RequiresPasswordReset)
	assert.Equal(t, []connector.PendingLink{{SourceID: "a", Provider: "google", Subject: "42"}}, report.PendingLinks)
	// The prefix is PHP's, or Laravel refuses the hash.
	assert.Equal(t, bcryptPassword, value(t, path, "SELECT password FROM users WHERE id = 1"))
	assert.Equal(t, "", value(t, path, "SELECT password FROM users WHERE id = 3"))

	_, exported := export(t, "laravel", path, appsource.ExportOptions{})
	assertPassword(t, exported["1"], "password")
	assert.Equal(t, "jane@example.com", exported["1"].Emails[0].Value)
	assert.True(t, exported["1"].Emails[0].Verified)
	assertPassword(t, exported["2"], "password")
	assert.Equal(t, "John Doe", exported["2"].Profile.Name)
	assert.True(t, exported["2"].Blocked)

	valid := argon2Hash("password")
	for _, phc := range []string{strings.Replace(valid, "argon2id", "argon2d", 1), valid[:40], "$argon2id$", valid + "!", valid + "="} {
		u := person("d", "d@example.com", hashed(t, valid))
		u.Password.PHCString = phc
		assert.Len(t, target(t, "laravel", path).ValidateUser(u), 1, phc)
	}
}

func TestLaravelUpsert(t *testing.T) {
	path := newDB(t, `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, email_verified_at TEXT,
		password TEXT NOT NULL, created_at TEXT, updated_at TEXT, deleted_at TEXT)`,
		`INSERT INTO users VALUES (1, 'Jane Doe', 'Jane@Example.com', '2020-01-01', 'hers', '2020-01-01', '2020-01-01', '2024-01-01')`,
		`INSERT INTO users VALUES (2, 'John', 'john@example.com', NULL, 'theirs', '2020-01-01', '2020-01-01', NULL)`)
	jane := person("a", "jane@example.com")
	jane.Emails[0].Verified = false
	report := importInto(t, "laravel", path, mapping.Mapping{}, true, jane, person("b", "john@example.com"))
	assert.Equal(t, map[string]string{"a": "1", "b": "2"}, report.TargetIDs)
	assert.Empty(t, report.RequiresPasswordReset)
	// She is still deleted, and signs in as before once restored.
	assert.Equal(t, "Jane Doe|Jane@Example.com|2020-01-01|hers|2024-01-01",
		value(t, path, "SELECT name || '|' || email || '|' || email_verified_at || '|' || password || '|' || deleted_at FROM users WHERE id = 1"))
	assert.Equal(t, "John|NULL", value(t, path, "SELECT name || '|' || COALESCE(email_verified_at, 'NULL') FROM users WHERE id = 2"))
}
