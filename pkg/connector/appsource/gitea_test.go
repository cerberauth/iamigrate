package appsource_test

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/scrypt"
)

func TestGitea(t *testing.T) {
	salt := []byte("0123456789abcdef")
	hexSalt := hex.EncodeToString(salt)
	derive := func(salt []byte, iterations int) string {
		key, err := pbkdf2.Key(sha256.New, "password", salt, iterations, 50)
		require.NoError(t, err)
		return hex.EncodeToString(key)
	}
	scryptKey, err := scrypt.Key([]byte("password"), salt, 1024, 8, 1, 50)
	require.NoError(t, err)
	stored := map[int][3]string{
		1: {derive(salt, 1000), "pbkdf2$1000$50", hexSalt},
		// A bare name, and the 10-character salt of old accounts.
		2: {derive([]byte("abcdefghij"), 10000), "pbkdf2", "abcdefghij"},
		3: {hex.EncodeToString(argon2.IDKey([]byte("password"), salt, 1, 1024, 1, 50)), "argon2$1$1024$1$50", hexSalt},
		4: {hex.EncodeToString(scryptKey), "scrypt$1024$8$1$50", hexSalt},
		5: {bcryptPassword, "bcrypt$10", hexSalt},
		6: {"00ff", "md5", hexSalt},
	}
	statements := []string{
		`CREATE TABLE "user" (id INTEGER, name TEXT, full_name TEXT, email TEXT, passwd TEXT, passwd_hash_algo TEXT,
			salt TEXT, language TEXT, is_active BOOLEAN, prohibit_login BOOLEAN, type INTEGER)`,
		`CREATE TABLE external_login_user (user_id INTEGER, provider TEXT, external_id TEXT)`,
		`INSERT INTO external_login_user VALUES (1, 'github', '42')`,
	}
	for id, p := range stored {
		statements = append(statements, fmt.Sprintf(`INSERT INTO "user" VALUES (%d, 'u%d', '', 'u%d@example.com', '%s', '%s', '%s', 'en-US', TRUE, FALSE, 0)`,
			id, id, id, p[0], p[1], p[2]))
	}
	path := newDB(t, statements...)
	for _, app := range []string{"gitea", "forgejo"} {
		m, users := export(t, app, path, appsource.ExportOptions{})
		assert.Equal(t, []string{"6"}, m.RequiresPasswordReset)
		for _, id := range []string{"1", "2", "3", "4", "5"} {
			assertPassword(t, users[id], "password")
		}
		assert.False(t, users["1"].Blocked)
		assert.True(t, users["1"].Emails[0].Verified)
		assert.Equal(t, "42", users["1"].LinkedIdentities[0].Subject)
	}
}
