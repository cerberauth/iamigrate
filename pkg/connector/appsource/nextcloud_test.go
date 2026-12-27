package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestNextcloud(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE oc_users (uid TEXT, displayname TEXT, password TEXT)`,
		`CREATE TABLE oc_preferences (userid TEXT, appid TEXT, configkey TEXT, configvalue TEXT)`,
		`INSERT INTO oc_users VALUES ('jane', 'Jane Doe', '1|`+bcryptPassword+`')`,
		`INSERT INTO oc_users VALUES ('argon', '', '3|`+argon2Hash("password")+`')`,
		`INSERT INTO oc_users VALUES ('sha', '', '`+sha1Hex("password")+`')`,
		`INSERT INTO oc_users VALUES ('peppered', '', '`+bcryptPassword+`')`,
		`INSERT INTO oc_preferences VALUES ('jane', 'settings', 'email', 'jane@example.com')`,
		`INSERT INTO oc_preferences VALUES ('sha', 'core', 'enabled', 'false')`,
	)
	m, users := export(t, "nextcloud", path, appsource.ExportOptions{})
	assert.Equal(t, []string{"peppered"}, m.RequiresPasswordReset)
	jane := users["jane"]
	assert.Equal(t, "jane", jane.Username)
	assert.Equal(t, "Jane Doe", jane.Profile.Name)
	assert.Equal(t, "jane@example.com", jane.Emails[0].Value)
	for _, id := range []string{"jane", "argon", "sha"} {
		assertPassword(t, users[id], "password")
	}
	assert.True(t, users["sha"].Blocked)
	assertReset(t, users["peppered"], cmf.AlgBcrypt)
}

func TestOwnCloud(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE oc_users (uid TEXT, displayname TEXT, password TEXT)`,
		`CREATE TABLE oc_accounts (user_id TEXT, email TEXT, state INTEGER)`,
		`INSERT INTO oc_users VALUES ('jane', 'Jane', '1|`+bcryptPassword+`')`,
		`INSERT INTO oc_accounts VALUES ('jane', 'jane@example.com', 2)`,
	)
	_, users := export(t, "owncloud", path, appsource.ExportOptions{})
	assertPassword(t, users["jane"], "password")
	assert.Equal(t, "jane@example.com", users["jane"].Emails[0].Value)
	assert.True(t, users["jane"].Blocked)
}
