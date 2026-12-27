package appsource

import (
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// OpenCart 2 and later. bcrypt, Argon2 and unsalted MD5 are carried; the
// salted, nested SHA-1 of OpenCart 2 and 3 accounts isn't.
func init() {
	Register(App{
		Name:   "opencart",
		Prefix: ocPrefix,
		Query: func(d Dialect) string {
			// Versions differ in columns: OpenCart 4 dropped salt.
			return "SELECT * FROM " + d.Table("customer") + " ORDER BY customer_id"
		},
		User: opencartUser,
	})
}

func opencartUser(row Record, _ []Record) Account {
	hash := row.Get("password")
	var password *cmf.Password
	switch {
	case hash == "" || strings.HasPrefix(hash, "$"):
		password = modular(hash, cmf.AlgSHA1)
	case len(hash) == 32:
		password = digest(cmf.AlgMD5, hash, "", "")
	default:
		password = nonPortable(cmf.AlgSHA1, hash)
	}
	return Account{
		ID: row.Get("customer_id"), Email: row.Get("email"), Phone: row.Get("telephone"),
		GivenName: row.Get("firstname"), FamilyName: row.Get("lastname"),
		// OpenCart 2 also has customers wait for approval.
		Blocked:  !row.Bool("status") || (row.Has("approved") && !row.Bool("approved")),
		Password: password,
	}
}
