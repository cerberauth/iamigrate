package appsource

import (
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

const (
	// ocPrefix is the table prefix ownCloud, and so Nextcloud and OpenCart,
	// install with.
	ocPrefix = "oc_"
	// ownCloudDisabled is ownCloud's state of a disabled account.
	ownCloudDisabled = "2"
)

// Nextcloud and ownCloud. The versioned bcrypt and Argon2 hashes ("1|",
// "2|", "3|") and the SHA-1 of the oldest accounts are carried; the legacy
// bcrypt peppered with the instance's passwordsalt isn't.
func init() {
	Register(App{
		Name:   "nextcloud",
		Prefix: ocPrefix,
		Query: func(d Dialect) string {
			preferences := d.Table("preferences")
			return "SELECT u.uid AS id, u.displayname, u.password, e.configvalue AS email, x.configvalue AS enabled FROM " +
				d.Table("users") + " u LEFT JOIN " + preferences + " e ON e.userid = u.uid AND e.appid = 'settings' AND e.configkey = 'email'" +
				" LEFT JOIN " + preferences + " x ON x.userid = u.uid AND x.appid = 'core' AND x.configkey = 'enabled' ORDER BY u.uid"
		},
		User: func(row Record, _ []Record) Account {
			a := ownCloudAccount(row)
			a.Blocked = row.Get("enabled") == "false"
			return a
		},
	})
	Register(App{
		Name:   "owncloud",
		Prefix: ocPrefix,
		// ownCloud 10 keeps emails in its accounts table.
		Query: func(d Dialect) string {
			return "SELECT u.uid AS id, u.displayname, u.password, a.email, a.state FROM " +
				d.Table("users") + " u LEFT JOIN " + d.Table("accounts") + " a ON a.user_id = u.uid ORDER BY u.uid"
		},
		User: func(row Record, _ []Record) Account {
			a := ownCloudAccount(row)
			a.Blocked = row.Get("state") == ownCloudDisabled
			return a
		},
	})
}

func ownCloudAccount(row Record) Account {
	return Account{
		ID: row.Get("id"), Username: row.Get("id"), Email: row.Get("email"), Name: row.Get("displayname"),
		Password: ownCloudPassword(row.Get("password")),
	}
}

// ownCloudPassword reads "version|hash", or a hash of before versions.
func ownCloudPassword(v string) *cmf.Password {
	version, hash, ok := strings.Cut(v, "|")
	switch {
	case ok && (version == "1" || version == "2" || version == "3"):
		return modular(hash, cmf.AlgBcrypt)
	case len(v) == 40 && !strings.HasPrefix(v, "$"):
		return digest(cmf.AlgSHA1, v, "", "")
	}
	return nonPortable(cmf.AlgBcrypt, v)
}
