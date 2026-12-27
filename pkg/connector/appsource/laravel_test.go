package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestLaravel(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE users (id INTEGER, name TEXT, email TEXT, email_verified_at TEXT, password TEXT, deleted_at TEXT)`,
		`INSERT INTO users VALUES (1, 'Jane Doe', 'jane@example.com', '2024-01-01', '`+bcryptPassword+`', NULL)`,
		`INSERT INTO users VALUES (2, 'John', 'john@example.com', NULL, '`+argon2Hash("password")+`', '2024-01-02')`,
	)
	m, users := export(t, "laravel", path, appsource.ExportOptions{})
	assert.Empty(t, m.RequiresPasswordReset)
	assert.Equal(t, "Jane Doe", users["1"].Profile.Name)
	assertPassword(t, users["1"], "password")
	assertPassword(t, users["2"], "password")
	assert.True(t, users["2"].Blocked)
	assert.False(t, users["2"].Emails[0].Verified)
}
