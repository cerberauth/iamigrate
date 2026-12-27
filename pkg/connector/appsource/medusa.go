package appsource

import "github.com/cerberauth/iamigrate/pkg/cmf"

// emailpass is Medusa's provider of email and password sign-in.
const medusaEmailPass = "emailpass"

// Medusa 2, on PostgreSQL: the customers with an account, their sign-ins
// with other providers linked. Its passwords, in the scrypt-kdf format,
// aren't carried.
func init() {
	Register(App{
		Name: "medusa",
		Query: func(d Dialect) string {
			return "SELECT id, email, first_name, last_name, phone FROM " + d.Table("customer") +
				" WHERE has_account = TRUE AND deleted_at IS NULL ORDER BY id"
		},
		Related: func(d Dialect) string {
			return "SELECT a.app_metadata ->> 'customer_id' AS user_id, p.provider, p.entity_id, " +
				"p.provider_metadata ->> 'password' AS password FROM " + d.Table("auth_identity") + " a JOIN " +
				d.Table("provider_identity") + " p ON p.auth_identity_id = a.id " +
				"WHERE a.deleted_at IS NULL AND p.deleted_at IS NULL ORDER BY p.provider, p.entity_id"
		},
		User: medusaUser,
	})
}

func medusaUser(row Record, identities []Record) Account {
	a := Account{
		ID: row.Get("id"), Email: row.Get("email"), Phone: row.Get("phone"),
		GivenName: row.Get("first_name"), FamilyName: row.Get("last_name"),
	}
	for _, i := range identities {
		if i.Get("provider") == medusaEmailPass {
			a.Password = nonPortable(cmf.AlgScrypt, i.Get("password"))
			continue
		}
		a.Links = append(a.Links, federated(i.Get("provider"), i.Get("entity_id")))
	}
	return a
}
