package appsource

import (
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// MediaWiki 1.24 and later. Its :pbkdf2:, :bcrypt:, :argon2: and unsalted
// :A: hashes are carried; the salted :B: MD5 and the layered ones that wrap
// an older hash aren't. Blocks are not read.
func init() {
	Register(App{
		Name: "mediawiki",
		Query: func(d Dialect) string {
			return "SELECT user_id AS id, user_name, user_real_name, user_email, user_email_authenticated, user_password FROM " +
				d.Table("user") +
				// The accounts MediaWiki runs its own maintenance as.
				" WHERE user_token NOT LIKE '*** INVALID ***%' ORDER BY user_id"
		},
		User: mediawikiUser,
	})
}

func mediawikiUser(row Record, _ []Record) Account {
	return Account{
		ID: row.Get("id"), Username: row.Get("user_name"), Name: row.Get("user_real_name"),
		Email:           row.Get("user_email"),
		EmailUnverified: row.Get("user_email_authenticated") == "",
		Password:        mediawikiPassword(row.Get("user_password")),
	}
}

// mediawikiPassword reads a ":type:parameters" hash.
func mediawikiPassword(v string) *cmf.Password {
	parts := strings.Split(v, ":")
	if len(parts) < 3 || parts[0] != "" {
		return nonPortable(cmf.AlgMD5, v)
	}
	switch typ, args := parts[1], parts[2:]; {
	case typ == string(cmf.AlgPBKDF2) && len(args) == 5:
		// digest:rounds:length:salt:hash
		return modular("$pbkdf2-"+args[0]+"$i="+args[1]+"$"+args[3]+"$"+args[4], cmf.AlgPBKDF2)
	case typ == string(cmf.AlgArgon2) && len(args) == 1:
		return modular(args[0], cmf.AlgArgon2)
	case typ == string(cmf.AlgBcrypt) && len(args) == 1:
		// cost$salt$hash, the salt and hash of the usual $2y$ form.
		if f := strings.Split(args[0], "$"); len(f) == 3 {
			cost := f[0]
			if len(cost) == 1 {
				cost = "0" + cost
			}
			return modular("$2y$"+cost+"$"+f[1]+f[2], cmf.AlgBcrypt)
		}
	case typ == "A" && len(args) == 1:
		return digest(cmf.AlgMD5, args[0], "", "")
	case strings.HasPrefix(typ, string(cmf.AlgPBKDF2)):
		return nonPortable(cmf.AlgPBKDF2, v)
	}
	return nonPortable(cmf.AlgMD5, v)
}
