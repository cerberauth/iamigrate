package appsource_test

import (
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // a digest the frameworks store
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"hash"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pbkdf2Hash is a PBKDF2 hash of "password".
func pbkdf2Hash() string { return pbkdf2PHC("sha256", sha256.New, "0123456789abcdef", 1000, 32) }

func pbkdf2PHC(name string, h func() hash.Hash, salt string, rounds, size int) string {
	key, err := pbkdf2.Key(h, "password", []byte(salt), rounds, size)
	if err != nil {
		panic(err)
	}
	b64 := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$pbkdf2-%s$i=%d$%s$%s", name, rounds, b64([]byte(salt)), b64(key))
}

func scryptPHC(t *testing.T, salt string, size int) string {
	t.Helper()
	return "$scrypt$ln=10,r=8,p=1$" + base64.RawStdEncoding.EncodeToString([]byte(salt)) + "$" + strings.TrimRight(scryptKey(t, []byte(salt), size), "=")
}

func authorities(v any) func(*cmf.User) {
	return func(u *cmf.User) { u.AppMetadata = map[string]any{"authorities": v} }
}

// refused checks that validate and the import both refuse passwords.
func refused(t *testing.T, app, path string, edit func(*cmf.User), hashes ...string) {
	t.Helper()
	for i, h := range hashes {
		u := person("refused", fmt.Sprintf("refused%d@example.com", i), hashed(t, h), edit)
		assert.Len(t, target(t, app, path).ValidateUser(u), 1, h)
		report := importInto(t, app, path, mapping.Mapping{}, false, u)
		require.Len(t, report.Failed, 1, h)
		assert.Equal(t, "TRANSLATION_ERROR", report.Failed[0].Code)
	}
}

func TestSpringSecurityTarget(t *testing.T) {
	path := newDB(t, `CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL, enabled BOOLEAN NOT NULL)`,
		`CREATE TABLE authorities (username TEXT NOT NULL REFERENCES users, authority TEXT NOT NULL)`)
	role := authorities("ROLE_USER, ROLE_ADMIN")
	all := []cmf.User{
		person("1", "bcrypt@example.com", hashed(t, bcryptPassword), role, func(u *cmf.User) { u.Username = "bcrypt" }),
		person("2", "argon2@example.com", hashed(t, argon2Hash("password")), authorities([]any{"ROLE_USER"}), blocked),
		person("3", "scrypt@example.com", hashed(t, scryptPHC(t, "0123456789abcdef", 32)), role),
		person("4", "pbkdf2@example.com", hashed(t, pbkdf2PHC("sha1", sha1.New, "01234567", 185000, 32)), role),
		person("5", "pbkdf58@example.com", hashed(t, pbkdf2PHC("sha256", sha256.New, "0123456789abcdef", 310000, 32)), role),
		person("6", "none@example.com", role, linked("google", "42")),
	}
	report := importInto(t, "spring-security", path, mapping.Mapping{Providers: map[string]string{"google": "google"}}, false, all...)
	assert.Empty(t, report.Failed)
	assert.Equal(t, "bcrypt", report.TargetIDs["1"])
	assert.Equal(t, []string{"6"}, report.RequiresPasswordReset)
	assert.Len(t, report.PendingLinks, 1)
	assert.Equal(t, []connector.DroppedIdentifier{{SourceID: "1", Kind: "email", Value: "bcrypt@example.com"}}, report.DroppedIdentifiers)
	assert.Equal(t, "{bcrypt}!", value(t, path, "SELECT password FROM users WHERE username = 'none@example.com'"))

	_, exported := export(t, "spring-security", path, appsource.ExportOptions{})
	for _, name := range []string{"bcrypt", "argon2@example.com", "scrypt@example.com", "pbkdf2@example.com", "pbkdf58@example.com"} {
		assertPassword(t, exported[name], "password")
	}
	assert.Equal(t, "ROLE_ADMIN,ROLE_USER", exported["bcrypt"].AppMetadata["authorities"])
	assert.True(t, exported["argon2@example.com"].Blocked)

	// Importing again adds no authority twice.
	again := importInto(t, "spring-security", path, mapping.Mapping{}, true, all[0])
	assert.Equal(t, []string{"1"}, again.Upserted)
	assert.Equal(t, "2", value(t, path, "SELECT COUNT(*) FROM authorities WHERE username = 'bcrypt'"))

	refused(t, "spring-security", path, role, scryptPHC(t, "salt", 64), pbkdf2Hash())
	refused(t, "spring-security", path, authorities(""), bcryptPassword)

	assert.Len(t, rollback(t, "spring-security", path, false, connector.DeleteRequest{User: all[0]}).Deleted, 1)
	assert.Equal(t, "0", value(t, path, "SELECT COUNT(*) FROM authorities WHERE username = 'bcrypt'"))
}

const aspnetTables = `CREATE TABLE "AspNetUsers" ("Id" TEXT PRIMARY KEY, "UserName" TEXT, "NormalizedUserName" TEXT UNIQUE, "Email" TEXT,
	"NormalizedEmail" TEXT, "EmailConfirmed" INTEGER NOT NULL, "PasswordHash" TEXT, "SecurityStamp" TEXT, "ConcurrencyStamp" TEXT,
	"PhoneNumber" TEXT, "PhoneNumberConfirmed" INTEGER NOT NULL, "TwoFactorEnabled" INTEGER NOT NULL, "LockoutEnd" TEXT,
	"LockoutEnabled" INTEGER NOT NULL, "AccessFailedCount" INTEGER NOT NULL);
	CREATE TABLE "AspNetUserLogins" ("LoginProvider" TEXT, "ProviderKey" TEXT, "ProviderDisplayName" TEXT, "UserId" TEXT NOT NULL)`

func TestASPNETIdentityTarget(t *testing.T) {
	path := newDB(t, aspnetTables)
	jane := person("auth0|1", "jane@example.com", hashed(t, pbkdf2Hash()), linked("google", "42"), func(u *cmf.User) {
		u.Phones = []cmf.Contact{{Value: "+33612345678", Verified: true}}
	})
	john := person("auth0|2", "john@example.com", blocked, func(u *cmf.User) { u.Username = "john" })
	m := mapping.Mapping{Providers: map[string]string{"google": "Google"}}
	report := importInto(t, "aspnet-identity", path, m, false, jane, john)
	assert.Empty(t, report.Failed)
	assert.Empty(t, report.PendingLinks)
	assert.Equal(t, "auth0|1", report.TargetIDs["auth0|1"])
	assert.Equal(t, "JANE@EXAMPLE.COM", value(t, path, `SELECT "NormalizedUserName" FROM "AspNetUsers" WHERE "Id" = 'auth0|1'`))

	_, exported := export(t, "aspnet-identity", path, appsource.ExportOptions{})
	assertPassword(t, exported["auth0|1"], "password")
	assert.Equal(t, jane.Phones[0].Value, exported["auth0|1"].Phones[0].Value)
	assert.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "Google", Subject: "42"}}, exported["auth0|1"].LinkedIdentities)
	assert.False(t, exported["auth0|1"].Blocked)
	assert.True(t, exported["auth0|2"].Blocked)
	assert.Equal(t, "john", exported["auth0|2"].Username)

	// A login already linked to someone else fails the user, whole.
	thief := person("auth0|3", "thief@example.com", linked("google", "42"))
	report = importInto(t, "aspnet-identity", path, m, false, thief)
	require.Len(t, report.Failed, 1)
	assert.Contains(t, report.Failed[0].Message, "already linked to the user auth0|1")
	// So does an ID and a name of two different users.
	mixed := person("auth0|2", "jane@example.com")
	report = importInto(t, "aspnet-identity", path, m, true, mixed)
	require.Len(t, report.Failed, 1)
	assert.Contains(t, report.Failed[0].Message, "two different users")
	assert.Equal(t, "2", value(t, path, `SELECT COUNT(*) FROM "AspNetUsers"`))

	// The user is found by ID when their name changed.
	jane.Emails[0].Value = "jane.doe@example.com"
	report = importInto(t, "aspnet-identity", path, m, true, jane)
	assert.Equal(t, []string{"auth0|1"}, report.Upserted)
	assert.Equal(t, "jane.doe@example.com", value(t, path, `SELECT "Email" FROM "AspNetUsers" WHERE "Id" = 'auth0|1'`))
	assert.Equal(t, "1", value(t, path, `SELECT COUNT(*) FROM "AspNetUserLogins"`))

	refused(t, "aspnet-identity", path, func(*cmf.User) {}, pbkdf2PHC("sha256", sha256.New, "short", 1000, 32))
	rollback(t, "aspnet-identity", path, false, connector.DeleteRequest{User: jane})
	assert.Equal(t, "0", value(t, path, `SELECT COUNT(*) FROM "AspNetUserLogins"`))
}

func TestDjangoTarget(t *testing.T) {
	path := newDB(t, `CREATE TABLE auth_user (id INTEGER PRIMARY KEY, password TEXT NOT NULL, last_login TEXT, is_superuser BOOLEAN NOT NULL,
		username TEXT NOT NULL UNIQUE, first_name TEXT NOT NULL, last_name TEXT NOT NULL, email TEXT NOT NULL, is_staff BOOLEAN NOT NULL,
		is_active BOOLEAN NOT NULL, date_joined TEXT NOT NULL)`)
	report := importInto(t, "django", path, mapping.Mapping{Providers: map[string]string{"google": "google"}}, false,
		person("a", "pbkdf2@example.com", hashed(t, pbkdf2Hash()), linked("google", "42")),
		person("b", "sha1@example.com", hashed(t, pbkdf2PHC("sha1", sha1.New, "saltsalt", 1000, 20))),
		person("c", "scrypt@example.com", hashed(t, scryptPHC(t, "saltsalt", 64))),
		person("d", "argon2@example.com", hashed(t, argon2Hash("password"))),
		person("e", "bcrypt@example.com", hashed(t, bcryptPassword)),
		person("f", "none@example.com", blocked, func(u *cmf.User) { u.Username, u.Profile.GivenName = "none", "No" }),
	)
	assert.Empty(t, report.Failed)
	assert.Equal(t, []string{"f"}, report.RequiresPasswordReset)
	assert.Len(t, report.PendingLinks, 1)
	_, exported := export(t, "django", path, appsource.ExportOptions{})
	for _, id := range []string{"1", "2", "3", "4", "5"} {
		assertPassword(t, exported[id], "password")
	}
	assert.Equal(t, "pbkdf2@example.com", exported["1"].Username)
	assert.Equal(t, "none", exported["6"].Username)
	assert.True(t, exported["6"].Blocked)
	assert.Equal(t, "0", value(t, path, "SELECT SUM(is_superuser) + SUM(is_staff) FROM auth_user"))
	// Django's reset form leaves out the users marked as without password.
	assert.True(t, strings.HasPrefix(value(t, path, "SELECT password FROM auth_user WHERE id = 6"), "pbkdf2_sha256$"))

	refused(t, "django", path, func(*cmf.User) {},
		pbkdf2PHC("sha256", sha256.New, "a$b", 1000, 32), pbkdf2PHC("sha256", sha256.New, "\xff\xfe", 1000, 32),
		pbkdf2PHC("sha256", sha256.New, "saltsalt", 1000, 20), scryptPHC(t, "saltsalt", 32))
}
