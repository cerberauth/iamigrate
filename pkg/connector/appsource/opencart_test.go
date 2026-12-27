package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestOpenCart(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE oc_customer (customer_id INTEGER, email TEXT, password TEXT, salt TEXT, firstname TEXT,
			lastname TEXT, telephone TEXT, status INTEGER)`,
		`INSERT INTO oc_customer VALUES (1, 'jane@example.com', '`+bcryptPassword+`', '', 'Jane', 'Doe', '+33612345678', 1)`,
		`INSERT INTO oc_customer VALUES (2, 'md5@example.com', '`+md5Hex("password")+`', '', 'A', 'B', '', 0)`,
		`INSERT INTO oc_customer VALUES (3, 'sha1@example.com', '0123456789012345678901234567890123456789', 'abc', 'A', 'B', NULL, 1)`,
	)
	m, users := export(t, "opencart", path, appsource.ExportOptions{})
	assert.Equal(t, []string{"3"}, m.RequiresPasswordReset)
	assert.Equal(t, []cmf.Contact{{Value: "+33612345678", Primary: true}}, users["1"].Phones)
	assertPassword(t, users["1"], "password")
	assertPassword(t, users["2"], "password")
	assert.True(t, users["2"].Blocked)
	assertReset(t, users["3"], cmf.AlgSHA1)
}

func TestOpenCart2Approval(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE oc_customer (customer_id INTEGER, email TEXT, password TEXT, status INTEGER, approved INTEGER)`,
		`INSERT INTO oc_customer VALUES (1, 'a@example.com', '', 1, 1)`,
		`INSERT INTO oc_customer VALUES (2, 'b@example.com', '', 1, 0)`,
	)
	_, users := export(t, "opencart", path, appsource.ExportOptions{})
	assert.False(t, users["1"].Blocked)
	assert.True(t, users["2"].Blocked)
}
