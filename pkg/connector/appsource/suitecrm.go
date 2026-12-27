package appsource

import (
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// SuiteCRM 7 and 8, its users with their primary email. The unsalted MD5 of
// old accounts is carried; bcrypt, which SuiteCRM computes over the
// password's MD5, isn't.
func init() {
	Register(App{
		Name: "suitecrm",
		Query: func(d Dialect) string {
			return "SELECT u.id, u.user_name, u.first_name, u.last_name, u.status, u.user_hash, e.email_address AS email, e.invalid_email FROM " +
				d.Table("users") + " u LEFT JOIN " + d.Table("email_addr_bean_rel") +
				" r ON r.bean_id = u.id AND r.bean_module = 'Users' AND r.primary_address = 1 AND r.deleted = 0 LEFT JOIN " +
				d.Table("email_addresses") + " e ON e.id = r.email_address_id AND e.deleted = 0 " +
				// Groups and portal accounts share the table and nobody signs in with them.
				"WHERE u.deleted = 0 AND u.is_group = 0 AND u.portal_only = 0 ORDER BY u.id"
		},
		User: suitecrmUser,
	})
}

func suitecrmUser(row Record, _ []Record) Account {
	hash := row.Get("user_hash")
	var password *cmf.Password
	switch {
	case strings.HasPrefix(hash, "$2"):
		password = nonPortable(cmf.AlgBcrypt, hash)
	case hash != "":
		password = digest(cmf.AlgMD5, hash, "", "")
	}
	return Account{
		ID: row.Get("id"), Username: row.Get("user_name"), Email: row.Get("email"),
		GivenName: row.Get("first_name"), FamilyName: row.Get("last_name"),
		Blocked:         row.Get("status") != "Active",
		EmailUnverified: row.Bool("invalid_email"),
		Password:        password,
	}
}
