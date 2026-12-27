package appsource_test

import (
	"fmt"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestXenForo(t *testing.T) {
	core12 := fmt.Sprintf(`a:1:{s:4:"hash";s:%d:"%s";}`, len(bcryptPassword), bcryptPassword)
	core := `a:3:{s:4:"hash";s:40:"0123456789012345678901234567890123456789";s:4:"salt";s:3:"abc";s:8:"hashFunc";s:4:"sha1";}`
	path := newDB(t,
		`CREATE TABLE xf_user (user_id INTEGER, username TEXT, email TEXT, user_state TEXT, is_banned INTEGER)`,
		`CREATE TABLE xf_user_authenticate (user_id INTEGER, scheme_class TEXT, data BLOB)`,
		`CREATE TABLE xf_user_connected_account (user_id INTEGER, provider TEXT, provider_key TEXT)`,
		`INSERT INTO xf_user VALUES (1, 'jane', 'jane@example.com', 'valid', 0)`,
		`INSERT INTO xf_user VALUES (2, 'old', 'old@example.com', 'email_confirm', 1)`,
		`INSERT INTO xf_user VALUES (3, 'sso', 'sso@example.com', 'valid', 0)`,
		`INSERT INTO xf_user_authenticate VALUES (1, 'XF:Core12', '`+core12+`')`,
		`INSERT INTO xf_user_authenticate VALUES (2, 'XF:Core', '`+core+`')`,
		`INSERT INTO xf_user_authenticate VALUES (3, 'XF:NoPassword', 'a:0:{}')`,
		`INSERT INTO xf_user VALUES (4, 'imported', 'i@example.com', 'valid', 0)`,
		`INSERT INTO xf_user_authenticate VALUES (4, 'XF:IPBoard40', '`+core12+`')`,
		`INSERT INTO xf_user_connected_account VALUES (3, 'google', '1234')`,
	)
	m, users := export(t, "xenforo", path, appsource.ExportOptions{})
	assert.Equal(t, []string{"2", "4"}, m.RequiresPasswordReset)
	assertPassword(t, users["1"], "password")
	assertReset(t, users["2"], cmf.AlgSHA256)
	assertReset(t, users["4"], cmf.AlgSHA256)
	assert.True(t, users["2"].Blocked)
	assert.False(t, users["2"].Emails[0].Verified)
	assert.Nil(t, users["3"].Password)
	assert.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google", Subject: "1234"}}, users["3"].LinkedIdentities)
}
