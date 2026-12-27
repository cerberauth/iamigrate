package appsource

import "github.com/cerberauth/iamigrate/pkg/cmf"

// Devise (Rails), its users table. Its bcrypt hashes are carried, unless the
// application peppers them (config.pepper): give it as --app-secret to have
// those users reset theirs.
func init() {
	Register(App{
		Name: "devise",
		Query: func(d Dialect) string {
			// The columns depend on the modules the application enables.
			return "SELECT * FROM " + d.Table("users") + " ORDER BY " + colID
		},
		User: deviseUser,
		WithSecret: func(a *Account, _ string) {
			if a.Password != nil {
				a.Password = nonPortable(cmf.AlgBcrypt, a.Password.Hash.Value)
			}
		},
	})
}

func deviseUser(row Record, _ []Record) Account {
	a := Account{
		ID: row.Get(colID), Email: row.Get(colEmail), Username: row.Get("username"), Name: row.Get("name"),
		GivenName: row.Get("first_name"), FamilyName: row.Get("last_name"),
		// Lockable, and the usual soft deletions.
		Blocked:         row.Get("locked_at") != "" || row.Get(colDeletedAt) != "" || row.Get("discarded_at") != "",
		EmailUnverified: unconfirmed(row, "confirmed_at"),
		Password:        modular(row.Get("encrypted_password"), cmf.AlgBcrypt),
	}
	// Omniauthable keeps one provider per user.
	if provider, uid := row.Get("provider"), row.Get("uid"); provider != "" && provider != colEmail && uid != "" {
		a.Links = append(a.Links, federated(provider, uid))
	}
	return a
}
