package appsource

import (
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// Joomla 3 and later. bcrypt, Argon2 and the salted MD5 of old accounts are
// carried; phpass ($P$) hashes aren't.
func init() {
	Register(App{
		Name: "joomla",
		// Joomla generates a random prefix for each installation.
		PrefixRequired: true,
		Query: func(d Dialect) string {
			return "SELECT id, name, username, email, password, block, activation FROM " + d.Table("users") + " ORDER BY id"
		},
		User: joomlaUser,
	})
}

func joomlaUser(row Record, _ []Record) Account {
	blocked := row.Bool("block")
	return Account{
		ID: row.Get("id"), Username: row.Get("username"), Email: row.Get("email"), Name: row.Get("name"),
		Blocked: blocked,
		// A blocked account still holding an activation token never
		// confirmed its email; on an active one the token is a password
		// reset's.
		EmailUnverified: blocked && row.Get("activation") != "",
		Password:        joomlaPassword(row.Get("password")),
	}
}

func joomlaPassword(v string) *cmf.Password {
	if v == "" || strings.HasPrefix(v, "$") {
		return modular(v, cmf.AlgMD5)
	}
	// md5(password + salt) as "digest:salt".
	hash, salt, _ := strings.Cut(v, ":")
	return digest(cmf.AlgMD5, hash, salt, cmf.SaltSuffix)
}
