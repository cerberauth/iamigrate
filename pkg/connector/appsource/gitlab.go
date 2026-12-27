package appsource

import (
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// gitlabPBKDF2Prefix starts the passlib-style hashes of FIPS instances.
const gitlabPBKDF2Prefix = "$pbkdf2-sha512$"

// GitLab, its people and their linked identities. Both its bcrypt hashes and
// the PBKDF2-SHA512 ones of FIPS instances are carried.
func init() {
	Register(App{
		Name: "gitlab",
		Query: func(d Dialect) string {
			// Bots and other internal users have another user_type; people had
			// none before GitLab 16.
			return "SELECT id, username, name, email, encrypted_password, state, confirmed_at, preferred_language FROM " +
				d.Table("users") + " WHERE user_type = 0 OR user_type IS NULL ORDER BY id"
		},
		Related: func(d Dialect) string {
			return "SELECT user_id, provider, extern_uid FROM " + d.Table("identities") + " ORDER BY user_id, provider"
		},
		User: gitlabUser,
	})
}

func gitlabUser(row Record, identities []Record) Account {
	state := row.Get("state")
	a := Account{
		ID: row.Get("id"), Username: row.Get("username"), Name: row.Get("name"), Email: row.Get("email"),
		Locale: row.Get("preferred_language"),
		// A deactivated user reactivates by signing in.
		Blocked:         state != "active" && state != "deactivated",
		EmailUnverified: row.Get("confirmed_at") == "",
		Password:        gitlabPassword(row.Get("encrypted_password")),
	}
	for _, i := range identities {
		a.Links = append(a.Links, federated(i.Get("provider"), i.Get("extern_uid")))
	}
	return a
}

// gitlabPassword reads bcrypt, or "$pbkdf2-sha512$rounds$salt$checksum" whose
// base64 writes "." for "+".
func gitlabPassword(v string) *cmf.Password {
	rest, ok := strings.CutPrefix(v, gitlabPBKDF2Prefix)
	if !ok {
		return modular(v, cmf.AlgBcrypt)
	}
	parts := strings.Split(strings.ReplaceAll(rest, ".", "+"), "$")
	if len(parts) != 3 {
		return nonPortable(cmf.AlgPBKDF2, v)
	}
	return modular(gitlabPBKDF2Prefix+"i="+parts[0]+"$"+parts[1]+"$"+parts[2], cmf.AlgPBKDF2)
}
