package appsource_test

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const betterAuthAccount = `CREATE TABLE account (id TEXT PRIMARY KEY, accountId TEXT NOT NULL, providerId TEXT NOT NULL, userId TEXT NOT NULL,
	password TEXT, createdAt DATE NOT NULL, updatedAt DATE NOT NULL)`

// betterAuthNative is a hash of "password" as Better Auth makes them, and
// the same in PHC form.
func betterAuthNative(t *testing.T) (stored, phc string) {
	t.Helper()
	stored = "662e49f05b617135607062e44826f9a3:dbfbbf78137322ea091348fe6fb00de6eb7b62988452af3706c6c4c31297ccd9397de62888c78db107b7ebf49a9e9cd61cdc974382c5988f4ee7fd60fe2aeeb8"
	salt, key, _ := strings.Cut(stored, ":")
	raw, err := hex.DecodeString(key)
	require.NoError(t, err)
	b64 := base64.RawStdEncoding.EncodeToString
	return stored, "$scrypt$ln=14,r=16,p=1$" + b64([]byte(salt)) + "$" + b64(raw)
}

func TestAuthJSToBetterAuth(t *testing.T) {
	source := newDB(t,
		`CREATE TABLE users (id TEXT, name TEXT, email TEXT, emailVerified TEXT)`,
		`CREATE TABLE accounts (userId TEXT, type TEXT, provider TEXT, providerAccountId TEXT)`,
		`INSERT INTO users VALUES ('u1', 'Jane', 'Jane@example.com', '2024-01-01')`,
		`INSERT INTO accounts VALUES ('u1', 'oauth', 'github', '42')`,
		`INSERT INTO accounts VALUES ('u1', 'oauth', 'google', '7')`)
	_, exported := export(t, "authjs", source, appsource.ExportOptions{})

	path := newDB(t, `CREATE TABLE "user" (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, emailVerified INTEGER NOT NULL,
		image TEXT, createdAt DATE NOT NULL, updatedAt DATE NOT NULL)`, betterAuthAccount)
	report := importInto(t, "better-auth", path, mapping.Mapping{Providers: map[string]string{"github": "github"}}, false, exported["u1"])
	assert.Empty(t, report.Failed)
	// Users keep their ID, which the application's own tables refer to.
	assert.Equal(t, map[string]string{"u1": "u1"}, report.TargetIDs)
	assert.Equal(t, []connector.PendingLink{{SourceID: "u1", Provider: "google", Subject: "7"}}, report.PendingLinks)
	assert.Equal(t, "Jane|jane@example.com|1", value(t, path, `SELECT name || '|' || email || '|' || emailVerified FROM "user"`))
	assert.Equal(t, "github|42|u1", value(t, path, `SELECT providerId || '|' || accountId || '|' || userId FROM account`))
}

func TestBetterAuthTarget(t *testing.T) {
	// The names Drizzle gives the columns, and the plugins' ones.
	path := newDB(t, `CREATE TABLE "user" (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, email_verified INTEGER NOT NULL,
		image TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, username TEXT UNIQUE, display_username TEXT, banned INTEGER,
		phone_number TEXT, phone_number_verified INTEGER)`,
		`CREATE TABLE account (id INTEGER PRIMARY KEY, account_id TEXT NOT NULL, provider_id TEXT NOT NULL, user_id TEXT NOT NULL, password TEXT,
		created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)`)
	stored, phc := betterAuthNative(t)
	jane := person("1", "jane@example.com", hashed(t, phc), func(u *cmf.User) {
		u.Username, u.Phones = "Jane", []cmf.Contact{{Value: "+33612345678", Verified: true}}
	})
	john := person("2", "john@example.com", hashed(t, bcryptPassword), blocked)
	report := importInto(t, "better-auth", path, mapping.Mapping{}, false, jane, john, person("3", "argon2@example.com", hashed(t, argon2Hash("password"))))
	assert.Empty(t, report.Failed)
	assert.Empty(t, report.DroppedIdentifiers)
	assert.Equal(t, stored, value(t, path, "SELECT password FROM account WHERE user_id = '1' AND provider_id = 'credential' AND account_id = '1'"))
	assert.Equal(t, bcryptPassword, value(t, path, "SELECT password FROM account WHERE user_id = '2'"))
	assert.Equal(t, "jane|Jane|+33612345678|0", value(t, path, `SELECT username || '|' || display_username || '|' || phone_number || '|' || banned FROM "user" WHERE id = '1'`))
	assert.Equal(t, "1", value(t, path, `SELECT banned FROM "user" WHERE id = '2'`))

	// An upsert replaces the password in place.
	again := importInto(t, "better-auth", path, mapping.Mapping{}, true, person("1", "jane@example.com", hashed(t, bcryptPassword)))
	assert.Equal(t, []string{"1"}, again.Upserted)
	assert.Equal(t, "1", value(t, path, "SELECT COUNT(*) FROM account WHERE user_id = '1'"))
	assert.Equal(t, bcryptPassword, value(t, path, "SELECT password FROM account WHERE user_id = '1'"))

	refused(t, "better-auth", path, func(*cmf.User) {}, scryptPHC(t, "salt", 64))
	assert.Len(t, rollback(t, "better-auth", path, false, connector.DeleteRequest{User: jane}).Deleted, 1)
	assert.Equal(t, "0", value(t, path, "SELECT COUNT(*) FROM account WHERE user_id = '1'"))
}

func TestBetterAuthWithoutPlugins(t *testing.T) {
	path := newDB(t, `CREATE TABLE "user" (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, emailVerified INTEGER NOT NULL,
		createdAt DATE NOT NULL, updatedAt DATE NOT NULL)`, betterAuthAccount)
	jane := person("1", "jane@example.com", func(u *cmf.User) { u.Username, u.Phones = "jane", []cmf.Contact{{Value: "+33612345678"}} })
	report := importInto(t, "better-auth", path, mapping.Mapping{}, false, jane, person("2", "john@example.com", blocked))
	assert.Equal(t, []string{"1"}, report.Succeeded)
	assert.Equal(t, []string{"1"}, report.RequiresPasswordReset)
	assert.Len(t, report.DroppedIdentifiers, 2)
	require.Len(t, report.Failed, 1)
	assert.Contains(t, report.Failed[0].Message, "banned")
}

func TestBetterAuthUpsert(t *testing.T) {
	path := newDB(t, `CREATE TABLE "user" (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, emailVerified INTEGER NOT NULL, image TEXT,
		createdAt DATE NOT NULL, updatedAt DATE NOT NULL, username TEXT UNIQUE, displayUsername TEXT, banned INTEGER, banExpires DATE,
		phoneNumber TEXT, phoneNumberVerified INTEGER)`, betterAuthAccount,
		`INSERT INTO "user" VALUES ('j', 'Jane Doe', 'jane@example.com', 1, 'jane.png', '', '', 'jane', 'Jane', 1, NULL, '+33612345678', 1)`,
		`INSERT INTO "user" VALUES ('s', 'Squatter', 'squatted@example.com', 0, NULL, '', '', NULL, NULL, 0, NULL, NULL, NULL)`,
		`INSERT INTO account VALUES ('1', 's', 'credential', 's', 'theirs', '', '')`,
		`INSERT INTO "user" VALUES ('b', 'Bob', 'bob@example.com', 1, NULL, '', '', NULL, NULL, 1, '2020-01-01T00:00:00.000Z', NULL, NULL)`)
	jane := person("1", "jane@example.com", func(u *cmf.User) { u.Phones = []cmf.Contact{{Value: "+33612345678"}} })
	jane.Emails[0].Verified = false
	report := importInto(t, "better-auth", path, mapping.Mapping{}, true, jane, person("2", "squatted@example.com"), person("3", "bob@example.com", blocked))
	require.Empty(t, report.Failed)
	assert.Equal(t, "Jane Doe|1|jane.png|jane|Jane|1|1", value(t, path,
		`SELECT name || '|' || emailVerified || '|' || image || '|' || username || '|' || displayUsername || '|' || banned || '|' || phoneNumberVerified FROM "user" WHERE id = 'j'`))
	// Whoever signed up with the email keeps their password, not confirmed.
	assert.Equal(t, "0", value(t, path, `SELECT emailVerified FROM "user" WHERE id = 's'`))
	// Better Auth lifts a ban at the user's first sign-in past its end.
	assert.Equal(t, "1|NULL", value(t, path, `SELECT banned || '|' || COALESCE(banExpires, 'NULL') FROM "user" WHERE id = 'b'`))
	assert.Equal(t, []string{"1", "3"}, report.RequiresPasswordReset)
}

func TestBetterAuthLinkOfSomeoneElse(t *testing.T) {
	path := newDB(t, `CREATE TABLE "user" (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL, emailVerified INTEGER NOT NULL,
		createdAt DATE NOT NULL, updatedAt DATE NOT NULL)`, betterAuthAccount, `INSERT INTO account VALUES ('1', '42', 'google', 'jane', NULL, '', '')`)
	report := importInto(t, "better-auth", path, google, false, person("2", "thief@example.com", hashed(t, bcryptPassword), linked("google", "42")))
	assert.Contains(t, failure(t, report).Message, "already linked to the user jane")
	assert.Equal(t, "0|1", value(t, path, `SELECT (SELECT COUNT(*) FROM "user") || '|' || (SELECT COUNT(*) FROM account)`))
}
