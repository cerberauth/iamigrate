package appsource_test

import (
	"crypto/sha1" //nolint:gosec // the hashes SMF 2.0 stores
	"encoding/hex"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/assert"
)

func sha1Hex(s string) string {
	sum := sha1.Sum([]byte(s)) //nolint:gosec // the hashes under test
	return hex.EncodeToString(sum[:])
}

func TestSMF(t *testing.T) {
	path := newDB(t,
		`CREATE TABLE smf_members (id_member INTEGER, member_name TEXT, real_name TEXT, email_address TEXT,
			passwd TEXT, is_activated INTEGER)`,
		`INSERT INTO smf_members VALUES (1, 'Jane', 'Jane &amp; co', 'jane@example.com', '`+sha1Hex("janepassword")+`', 1)`,
		`INSERT INTO smf_members VALUES (2, 'new', 'New', 'new@example.com', '`+bcryptPassword+`', 0)`,
		`INSERT INTO smf_members VALUES (3, 'banned', 'B', 'b@example.com', '', 11)`,
		`INSERT INTO smf_members VALUES (4, 'Émile', 'E', 'e@example.com', '`+sha1Hex("Émilepassword")+`', 3)`,
		`INSERT INTO smf_members VALUES (5, 'child', 'C', 'c@example.com', '', 5)`,
	)
	m, users := export(t, "smf", path, appsource.ExportOptions{})
	assert.Equal(t, []string{"2"}, m.RequiresPasswordReset)
	assert.Equal(t, "Jane & co", users["1"].Profile.Name)
	assertPassword(t, users["1"], "password")
	assertReset(t, users["2"], cmf.AlgBcrypt)
	assert.False(t, users["2"].Emails[0].Verified)
	assert.True(t, users["3"].Blocked)
	assertPassword(t, users["4"], "password")
	assert.True(t, users["4"].Blocked)
	assert.True(t, users["5"].Blocked)
	assert.False(t, users["1"].Blocked)
	assert.True(t, users["3"].Emails[0].Verified)
}
