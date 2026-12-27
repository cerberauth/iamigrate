package appsource

import "github.com/cerberauth/iamigrate/pkg/cmf"

// Laravel, its users table as Breeze, Fortify, Jetstream and Sanctum use it.
// Its bcrypt and Argon2 hashes are carried.
func init() {
	Register(App{
		Name: "laravel",
		Query: func(d Dialect) string {
			return "SELECT * FROM " + d.Table("users") + " ORDER BY " + colID
		},
		User: func(row Record, _ []Record) Account {
			return Account{
				ID: row.Get(colID), Email: row.Get(colEmail), Name: row.Get("name"),
				// Soft deleted.
				Blocked:         row.Get(colDeletedAt) != "",
				EmailUnverified: unconfirmed(row, "email_verified_at"),
				Password:        modular(row.Get("password"), cmf.AlgBcrypt),
			}
		},
	})
}
