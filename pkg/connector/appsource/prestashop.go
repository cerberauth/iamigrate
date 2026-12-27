package appsource

import "github.com/cerberauth/iamigrate/pkg/cmf"

// PrestaShop 1.6 and later. bcrypt is carried, and the MD5 of the cookie key
// and the password that earlier accounts keep, when the key is given.
// Guests, who have no account, and deleted customers are left out.
func init() {
	Register(App{
		Name:   "prestashop",
		Prefix: "ps_",
		Query: func(d Dialect) string {
			return "SELECT id_customer AS id, email, passwd, firstname, lastname, active FROM " +
				d.Table("customer") + " WHERE deleted = 0 AND is_guest = 0 ORDER BY id_customer"
		},
		User: prestashopUser,
		// The secret is the shop's _COOKIE_KEY_.
		WithSecret: func(a *Account, cookieKey string) {
			if a.Password != nil && !a.Password.Portable {
				a.Password = digest(cmf.AlgMD5, a.Password.Hash.Value, cookieKey, cmf.SaltPrefix)
			}
		},
	})
}

func prestashopUser(row Record, _ []Record) Account {
	return Account{
		ID: row.Get("id"), Email: row.Get("email"),
		GivenName: row.Get("firstname"), FamilyName: row.Get("lastname"),
		Blocked:  !row.Bool("active"),
		Password: modular(row.Get("passwd"), cmf.AlgMD5),
	}
}
