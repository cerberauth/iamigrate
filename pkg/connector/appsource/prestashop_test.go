package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestPrestaShop(t *testing.T) {
	const cookieKey = "cookie-key"
	path := newDB(t,
		`CREATE TABLE ps_customer (id_customer INTEGER, email TEXT, passwd TEXT, firstname TEXT, lastname TEXT,
			active INTEGER, deleted INTEGER, is_guest INTEGER)`,
		`INSERT INTO ps_customer VALUES (1, 'jane@example.com', '`+bcryptPassword+`', 'Jane', 'Doe', 1, 0, 0)`,
		`INSERT INTO ps_customer VALUES (2, 'old@example.com', '`+md5Hex(cookieKey+"password")+`', 'Old', '', 0, 0, 0)`,
		`INSERT INTO ps_customer VALUES (3, 'guest@example.com', 'x', '', '', 1, 0, 1)`,
		`INSERT INTO ps_customer VALUES (4, 'gone@example.com', 'x', '', '', 1, 1, 0)`,
	)
	m, users := export(t, "prestashop", path, appsource.ExportOptions{Secret: cookieKey})
	assert.Equal(t, 2, m.RecordCount)
	assert.Empty(t, m.RequiresPasswordReset)
	assert.Equal(t, "Jane Doe", users["1"].Profile.Name)
	assertPassword(t, users["1"], "password")
	assertPassword(t, users["2"], "password")
	assert.True(t, users["2"].Blocked)

	// Without the cookie key, its MD5 hashes can't be carried.
	m, users = export(t, "prestashop", path, appsource.ExportOptions{})
	assert.Equal(t, []string{"2"}, m.RequiresPasswordReset)
	assertReset(t, users["2"], cmf.AlgMD5)
}

func TestSecretOnlyForApplicationsTakingOne(t *testing.T) {
	assert.True(t, appsource.TakesSecret("prestashop"))
	assert.False(t, appsource.TakesSecret("drupal"))
	c, err := appsource.New("drupal")
	assert.NoError(t, err)
	_, err = c.Export(t.Context(), nil, appsource.ExportOptions{Driver: "sqlite", Secret: "x"})
	assert.ErrorContains(t, err, "drupal takes no --app-secret")
}
