package appsource

import (
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// Drupal 8 and later. bcrypt, the default since 10.1, and argon2 are
// carried; the stretched SHA-512 ($S$) and MD5 ($P$) hashes of earlier
// versions aren't.
func init() {
	Register(App{
		Name: "drupal",
		Query: func(d Dialect) string {
			// The anonymous user is uid 0.
			return "SELECT uid AS id, name, mail, pass, status, preferred_langcode, access FROM " +
				d.Table("users_field_data") + " WHERE uid > 0 AND default_langcode = 1 ORDER BY uid"
		},
		User: drupalUser,
	})
}

func drupalUser(row Record, _ []Record) Account {
	hash := row.Get("pass")
	fallback := cmf.AlgSHA512
	if strings.HasPrefix(hash, "$P$") || strings.HasPrefix(hash, "$H$") || strings.HasPrefix(hash, "U$") {
		fallback = cmf.AlgMD5
	}
	return Account{
		ID: row.Get("id"), Username: row.Get("name"), Email: row.Get("mail"),
		Locale:   row.Get("preferred_langcode"),
		Blocked:  !row.Bool("status"),
		Password: modular(hash, fallback),
	}
}
