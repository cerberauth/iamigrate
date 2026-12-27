package appsource

// Auth.js (NextAuth), its users and the provider accounts linked to them, in
// the tables of its SQL adapters (authjs) or of the Prisma one
// (authjs-prisma). Auth.js stores no passwords.
func init() {
	registerAuthJS("authjs", "users", "accounts")
	registerAuthJS("authjs-prisma", "User", "Account")
}

func registerAuthJS(name, users, accounts string) {
	Register(App{
		Name: name,
		Query: func(d Dialect) string {
			return "SELECT " + d.Quote(colID) + ", " + d.Quote("name") + ", " + d.Quote(colEmail) + ", " + d.Quote("emailVerified") +
				" FROM " + d.Table(users) + " ORDER BY " + d.Quote(colID)
		},
		Related: func(d Dialect) string {
			return "SELECT " + d.Quote("userId") + " AS user_id, " + d.Quote("provider") + ", " + d.Quote("providerAccountId") +
				" FROM " + d.Table(accounts) + " WHERE " + d.Quote("type") + " NOT IN ('credentials', 'webauthn') ORDER BY " +
				d.Quote("userId") + ", " + d.Quote("provider")
		},
		User: authJSUser,
	})
}

func authJSUser(row Record, accounts []Record) Account {
	a := Account{
		ID: row.Get(colID), Email: row.Get(colEmail), Name: row.Get("name"),
		EmailUnverified: unconfirmed(row, "emailVerified"),
	}
	for _, account := range accounts {
		a.Links = append(a.Links, federated(account.Get("provider"), account.Get("providerAccountId")))
	}
	return a
}
