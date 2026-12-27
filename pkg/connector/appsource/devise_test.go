package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestDevise(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE users (id INTEGER, email TEXT, encrypted_password TEXT, confirmed_at TEXT, locked_at TEXT, provider TEXT, uid TEXT)`,
		`INSERT INTO users VALUES (1, 'jane@example.com', '`+bcryptPassword+`', '2024-01-01', NULL, 'github', '42')`,
		`INSERT INTO users VALUES (2, 'john@example.com', '', NULL, '2024-01-02', NULL, NULL)`,
	)
	m, users := export(t, "devise", path, appsource.ExportOptions{})
	assert.Empty(t, m.RequiresPasswordReset)
	assertPassword(t, users["1"], "password")
	assert.True(t, users["1"].Emails[0].Verified)
	assert.Equal(t, "42", users["1"].LinkedIdentities[0].Subject)
	assert.False(t, users["2"].Emails[0].Verified)
	assert.True(t, users["2"].Blocked)
	assert.Nil(t, users["2"].Password)

	// Peppered hashes can't be carried.
	m, users = export(t, "devise", path, appsource.ExportOptions{Secret: "pepper"})
	assert.Equal(t, []string{"1"}, m.RequiresPasswordReset)
	assertReset(t, users["1"], cmf.AlgBcrypt)
}
