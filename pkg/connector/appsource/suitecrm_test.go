package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestSuiteCRM(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE users (id TEXT, user_name TEXT, first_name TEXT, last_name TEXT, status TEXT, user_hash TEXT,
			deleted INTEGER, is_group INTEGER, portal_only INTEGER)`,
		`CREATE TABLE email_addr_bean_rel (bean_id TEXT, bean_module TEXT, email_address_id TEXT, primary_address INTEGER, deleted INTEGER)`,
		`CREATE TABLE email_addresses (id TEXT, email_address TEXT, invalid_email INTEGER, deleted INTEGER)`,
		`INSERT INTO users VALUES ('1', 'jane', 'Jane', 'Doe', 'Active', '`+md5Hex("password")+`', 0, 0, 0)`,
		`INSERT INTO users VALUES ('2', 'john', NULL, 'Roe', 'Inactive', '`+bcryptPassword+`', 0, 0, 0)`,
		`INSERT INTO users VALUES ('3', 'gone', '', '', 'Active', '', 1, 0, 0)`,
		`INSERT INTO users VALUES ('4', 'team', '', '', 'Active', '', 0, 1, 0)`,
		`INSERT INTO email_addresses VALUES ('e1', 'jane@example.com', 0, 0)`,
		`INSERT INTO email_addresses VALUES ('e2', 'other@example.com', 0, 0)`,
		`INSERT INTO email_addr_bean_rel VALUES ('1', 'Users', 'e1', 1, 0)`,
		`INSERT INTO email_addr_bean_rel VALUES ('1', 'Users', 'e2', 0, 0)`,
	)
	m, users := export(t, "suitecrm", path, appsource.ExportOptions{})
	assert.Equal(t, 2, m.RecordCount)
	assert.Equal(t, []string{"2"}, m.RequiresPasswordReset)
	assert.Equal(t, "jane@example.com", users["1"].Emails[0].Value)
	assertPassword(t, users["1"], "password")
	assert.True(t, users["2"].Blocked)
	assertReset(t, users["2"], cmf.AlgBcrypt)
}
