package appsource_test

import (
	"crypto/pbkdf2"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"
)

// argon2Hash is the argon2id PHC string of password.
func argon2Hash(password string) string {
	salt := []byte("saltsaltsaltsalt")
	key := argon2.IDKey([]byte(password), salt, 2, 1024, 1, 32)
	return fmt.Sprintf("$argon2id$v=19$m=1024,t=2,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key))
}

func TestMediaWiki(t *testing.T) {
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha512.New, "password", salt, 1000, 64)
	require.NoError(t, err)
	stored := map[string]string{
		"1": ":pbkdf2:sha512:1000:64:" + base64.StdEncoding.EncodeToString(salt) + ":" + base64.StdEncoding.EncodeToString(key),
		"2": ":bcrypt:10$" + bcryptPassword[7:29] + "$" + bcryptPassword[29:],
		"3": ":argon2:" + argon2Hash("password"),
		"4": ":A:" + md5Hex("password"),
		"5": ":B:abcd1234:" + md5Hex("abcd1234-"+md5Hex("password")),
		"6": ":pbkdf2-legacyA:sha512:1000:64:x:y:z",
		"7": "",
	}
	statements := []string{`CREATE TABLE "user" (user_id INTEGER, user_name BLOB, user_real_name BLOB,
		user_email BLOB, user_email_authenticated BLOB, user_password BLOB, user_token BLOB)`,
		`INSERT INTO "user" VALUES (8, 'MediaWiki default', '', '', NULL, '', '*** INVALID ***')`}
	for id, hash := range stored {
		statements = append(statements, `INSERT INTO "user" VALUES (`+id+`, 'User `+id+`', '', 'u`+id+`@example.com', NULL, '`+hash+`', 'token')`)
	}
	m, users := export(t, "mediawiki", newDB(t, statements...), appsource.ExportOptions{})

	assert.Equal(t, []string{"5", "6"}, m.RequiresPasswordReset)
	assert.Equal(t, len(stored), m.RecordCount)
	assert.Equal(t, "User 1", users["1"].Username)
	assert.False(t, users["1"].Emails[0].Verified)
	for _, id := range []string{"1", "2", "3", "4"} {
		assertPassword(t, users[id], "password")
	}
	assertReset(t, users["5"], cmf.AlgMD5)
	assertReset(t, users["6"], cmf.AlgPBKDF2)
	assert.Nil(t, users["7"].Password)
}
