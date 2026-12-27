package appsource_test

import (
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGitLab(t *testing.T) {
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha512.New, "password", salt, 1000, 64)
	require.NoError(t, err)
	passlib := func(b []byte) string {
		return strings.ReplaceAll(base64.RawStdEncoding.EncodeToString(b), "+", ".")
	}
	path := newDB(t,
		`CREATE TABLE users (id INTEGER, username TEXT, name TEXT, email TEXT, encrypted_password TEXT, state TEXT,
			confirmed_at TEXT, preferred_language TEXT, user_type INTEGER)`,
		`CREATE TABLE identities (user_id INTEGER, provider TEXT, extern_uid TEXT)`,
		`INSERT INTO users VALUES (1, 'jane', 'Jane', 'jane@example.com', '`+bcryptPassword+`', 'active', '2024-01-01', 'en', 0)`,
		`INSERT INTO users VALUES (2, 'fips', 'F', 'fips@example.com', '$pbkdf2-sha512$1000$`+passlib(salt)+`$`+passlib(key)+`', 'blocked', NULL, NULL, NULL)`,
		`INSERT INTO users VALUES (3, 'bot', 'Bot', 'bot@example.com', '', 'active', NULL, NULL, 2)`,
		`INSERT INTO identities VALUES (1, 'saml', 'jane@corp')`,
	)
	m, users := export(t, "gitlab", path, appsource.ExportOptions{})
	assert.Equal(t, 2, m.RecordCount)
	assert.Empty(t, m.RequiresPasswordReset)
	assertPassword(t, users["1"], "password")
	assertPassword(t, users["2"], "password")
	assert.True(t, users["2"].Blocked)
	assert.False(t, users["2"].Emails[0].Verified)
	assert.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "saml", Subject: "jane@corp"}}, users["1"].LinkedIdentities)
}
