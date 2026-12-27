package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestMyBB(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE mybb_users (uid INTEGER, username TEXT, email TEXT, password TEXT, salt TEXT, usergroup INTEGER)`,
		`INSERT INTO mybb_users VALUES (1, 'jane', 'jane@example.com', '`+md5Hex(md5Hex("abc")+md5Hex("password"))+`', 'abc', 2)`,
		`INSERT INTO mybb_users VALUES (2, 'new', 'new@example.com', '', '', 5)`,
		`INSERT INTO mybb_users VALUES (3, 'banned', 'banned@example.com', 'x', 'y', 7)`,
	)
	m, users := export(t, "mybb", path, appsource.ExportOptions{})
	assert.Equal(t, []string{"1", "3"}, m.RequiresPasswordReset)
	assertReset(t, users["1"], cmf.AlgMD5)
	assert.Equal(t, "abc", users["1"].Password.Salt.Value)
	assert.False(t, users["2"].Emails[0].Verified)
	assert.Nil(t, users["2"].Password)
	assert.True(t, users["3"].Blocked)
}
