package appsource_test

import (
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // the hashes the frameworks store
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/scrypt"
)

func derive(t *testing.T, h func() hash.Hash, salt []byte, rounds, size int) []byte {
	t.Helper()
	key, err := pbkdf2.Key(h, "password", salt, rounds, size)
	require.NoError(t, err)
	return key
}

func scryptKey(t *testing.T, salt []byte, size int) string {
	t.Helper()
	key, err := scrypt.Key([]byte("password"), salt, 1024, 8, 1, size)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(key)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestSpringSecurity(t *testing.T) {
	salt := []byte("0123456789abcdef")
	stored := map[string]string{
		"bcrypt":  "{bcrypt}" + bcryptPassword,
		"bare":    bcryptPassword,
		"argon2":  "{argon2@SpringSecurity_v5_8}" + argon2Hash("password"),
		"pbkdf2":  "{pbkdf2}" + hex.EncodeToString(append(salt[:8:8], derive(t, sha1.New, salt[:8], 185000, 32)...)),
		"pbkdf58": "{pbkdf2@SpringSecurity_v5_8}" + hex.EncodeToString(append(salt[:16:16], derive(t, sha256.New, salt, 310000, 32)...)),
		"scrypt":  "{scrypt}$a0801$" + base64.StdEncoding.EncodeToString(salt) + "$" + scryptKey(t, salt, 32),
		"sha":     "{SHA-256}{c2FsdA==}" + sha256Hex("password{c2FsdA==}"),
		"md5":     "{MD5}" + md5Hex("password"),
		"ldap":    "{ldap}{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=",
		"clear":   "{noop}password",
		"unknown": "secret",
		"dollar":  "$ecret",
		"brace":   "{x}a-long-cleartext-password-0123456789",
		"std":     "{sha256}" + sha256Hex("x"),
	}
	statements := []string{
		`CREATE TABLE users (username TEXT, password TEXT, enabled BOOLEAN)`,
		`CREATE TABLE authorities (username TEXT, authority TEXT)`,
		`INSERT INTO authorities VALUES ('bare', 'ROLE_USER')`,
		`INSERT INTO authorities VALUES ('bare', 'ROLE_ADMIN')`,
	}
	for name, v := range stored {
		statements = append(statements, fmt.Sprintf(`INSERT INTO users VALUES ('%s', '%s', TRUE)`, name, v))
	}
	m, users := export(t, "spring-security", newDB(t, statements...), appsource.ExportOptions{})
	assert.ElementsMatch(t, []string{"brace", "clear", "dollar", "std", "unknown"}, m.RequiresPasswordReset)
	for _, name := range []string{"bcrypt", "bare", "argon2", "pbkdf2", "pbkdf58", "scrypt", "sha", "md5", "ldap"} {
		assertPassword(t, users[name], "password")
	}
	assert.Equal(t, "ROLE_ADMIN,ROLE_USER", users["bare"].AppMetadata["authorities"])
	assert.Nil(t, users["clear"].Password)
	for _, name := range []string{"unknown", "dollar", "brace"} {
		assert.Nil(t, users[name].Password, name)
	}
	assertReset(t, users["std"], cmf.AlgSHA256)
}

func TestASPNETIdentity(t *testing.T) {
	salt := []byte("0123456789abcdef")
	v2 := append(append([]byte{0}, salt...), derive(t, sha1.New, salt, 1000, 32)...)
	v3 := []byte{1}
	v3 = binary.BigEndian.AppendUint32(v3, 2)
	v3 = binary.BigEndian.AppendUint32(v3, 1000)
	v3 = binary.BigEndian.AppendUint32(v3, 16)
	v3 = append(append(v3, salt...), derive(t, sha512.New, salt, 1000, 32)...)
	path := newDB(t,
		`CREATE TABLE "AspNetUsers" ("Id" TEXT, "UserName" TEXT, "Email" TEXT, "EmailConfirmed" BOOLEAN, "PhoneNumber" TEXT,
			"PhoneNumberConfirmed" BOOLEAN, "PasswordHash" TEXT, "LockoutEnabled" BOOLEAN, "LockoutEnd" TEXT)`,
		`CREATE TABLE "AspNetUserLogins" ("UserId" TEXT, "LoginProvider" TEXT, "ProviderKey" TEXT)`,
		`INSERT INTO "AspNetUsers" VALUES ('v2', 'v2', 'v2@example.com', TRUE, '+33612345678', TRUE, '`+
			base64.StdEncoding.EncodeToString(v2)+`', TRUE, '2999-01-01 00:00:00+00:00')`,
		`INSERT INTO "AspNetUsers" VALUES ('v3', 'v3', 'v3@example.com', FALSE, NULL, FALSE, '`+
			base64.StdEncoding.EncodeToString(v3)+`', TRUE, '2000-01-01 00:00:00+00:00')`,
		`INSERT INTO "AspNetUsers" VALUES ('bad', 'bad', NULL, FALSE, NULL, FALSE, 'AQID', FALSE, NULL)`,
		`INSERT INTO "AspNetUserLogins" VALUES ('v2', 'Google', '42')`,
	)
	m, users := export(t, "aspnet-identity", path, appsource.ExportOptions{})
	assert.Equal(t, []string{"bad"}, m.RequiresPasswordReset)
	assertPassword(t, users["v2"], "password")
	assertPassword(t, users["v3"], "password")
	assert.True(t, users["v2"].Blocked)
	assert.False(t, users["v3"].Blocked)
	assert.Equal(t, []cmf.Contact{{Value: "+33612345678", Verified: true, Primary: true}}, users["v2"].Phones)
	assert.Equal(t, "42", users["v2"].LinkedIdentities[0].Subject)
}

func TestDjango(t *testing.T) {
	salt := []byte("saltsalt")
	b64 := base64.StdEncoding.EncodeToString
	stored := map[int]string{
		1:  "pbkdf2_sha256$1000$saltsalt$" + b64(derive(t, sha256.New, salt, 1000, 32)),
		2:  "pbkdf2_sha1$1000$saltsalt$" + b64(derive(t, sha1.New, salt, 1000, 20)),
		3:  "argon2" + argon2Hash("password"),
		4:  "bcrypt$" + bcryptPassword,
		5:  "scrypt$1024$saltsalt$8$1$" + scryptKey(t, salt, 64),
		6:  "md5$abc$" + md5Hex("abcpassword"),
		7:  "sha1$abc$" + sha1Hex("abcpassword"),
		8:  md5Hex("password"),
		9:  "bcrypt_sha256$" + bcryptPassword,
		10: "!unusable",
	}
	statements := []string{`CREATE TABLE auth_user (id INTEGER, username TEXT, email TEXT, password TEXT, first_name TEXT,
		last_name TEXT, is_active BOOLEAN)`}
	for id, v := range stored {
		statements = append(statements, fmt.Sprintf(`INSERT INTO auth_user VALUES (%d, 'u%d', '', '%s', '', '', TRUE)`, id, id, v))
	}
	m, users := export(t, "django", newDB(t, statements...), appsource.ExportOptions{})
	assert.Equal(t, []string{"9"}, m.RequiresPasswordReset)
	for _, id := range []string{"1", "2", "3", "4", "5", "6", "7", "8"} {
		assertPassword(t, users[id], "password")
	}
	assert.Nil(t, users["10"].Password)
}
