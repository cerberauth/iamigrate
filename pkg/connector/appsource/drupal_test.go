package appsource_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func TestDrupal(t *testing.T) {
	prefix := "d_"
	path := newDB(t,
		`CREATE TABLE d_users_field_data (uid INTEGER, name TEXT, mail TEXT, pass BLOB, status INTEGER,
			preferred_langcode TEXT, access INTEGER, default_langcode INTEGER)`,
		`INSERT INTO d_users_field_data VALUES (0, '', '', NULL, 0, 'en', 0, 1)`,
		`INSERT INTO d_users_field_data VALUES (1, 'jane', 'jane@example.com', '`+bcryptPassword+`', 1, 'fr', 0, 1)`,
		`INSERT INTO d_users_field_data VALUES (2, 'old', 'old@example.com', '$S$DabcdefghIJKLMNOPQRSTUVWXYZ0123456789abcdefghij', 0, 'en', 0, 1)`,
		`INSERT INTO d_users_field_data VALUES (3, 'older', NULL, '$P$Babcdefghijklmnopqrstuvwxyz01234', 1, 'en', 0, 1)`,
	)
	m, users := export(t, "drupal", path, appsource.ExportOptions{TablePrefix: &prefix})

	assert.Equal(t, 3, m.RecordCount)
	assert.Equal(t, []string{"2", "3"}, m.RequiresPasswordReset)
	jane := users["1"]
	assert.Equal(t, "jane", jane.Username)
	assert.Equal(t, "fr", jane.Profile.Locale)
	assert.False(t, jane.Blocked)
	assert.Equal(t, []cmf.Contact{{Value: "jane@example.com", Verified: true, Primary: true}}, jane.Emails)
	assertPassword(t, jane, "password")
	assert.True(t, users["2"].Blocked)
	assertReset(t, users["2"], cmf.AlgSHA512)
	assertReset(t, users["3"], cmf.AlgMD5)
}
