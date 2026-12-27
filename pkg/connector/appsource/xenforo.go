package appsource

import (
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// XenForo 2, its connected accounts linked. The bcrypt and Argon2 hashes of
// XF:Core12 are carried; those of XenForo 1.0 and 1.1, and of imported
// forums, aren't.
func init() {
	Register(App{
		Name:   "xenforo",
		Prefix: "xf_",
		Query: func(d Dialect) string {
			return "SELECT u.user_id AS id, u.username, u.email, u.user_state, u.is_banned, a.scheme_class, a.data FROM " +
				d.Table("user") + " u LEFT JOIN " + d.Table("user_authenticate") + " a ON a.user_id = u.user_id ORDER BY u.user_id"
		},
		Related: func(d Dialect) string {
			return "SELECT user_id, provider, provider_key FROM " + d.Table("user_connected_account") + " ORDER BY user_id, provider"
		},
		User: xenforoUser,
	})
}

func xenforoUser(row Record, connected []Record) Account {
	state := row.Get("user_state")
	a := Account{
		ID: row.Get("id"), Username: row.Get("username"), Email: row.Get("email"),
		Blocked:         row.Bool("is_banned") || state == "disabled" || state == "rejected",
		EmailUnverified: strings.HasPrefix(state, "email_confirm"),
		Password:        xenforoPassword(row.Get("scheme_class"), row.Get("data")),
	}
	for _, c := range connected {
		a.Links = append(a.Links, federated(c.Get("provider"), c.Get("provider_key")))
	}
	return a
}

// xenforoPassword reads the hash of an authentication scheme. Only Core12's is
// of the password itself: an imported forum's may be a bcrypt of its MD5.
func xenforoPassword(scheme, data string) *cmf.Password {
	hash, ok := serializedString(data, "hash")
	if !ok {
		hash = data
	}
	switch scheme {
	case "XF:NoPassword", "XenForo_Authentication_NoPassword":
		return nil
	case "XF:Core12", "XenForo_Authentication_Core12":
		return modular(hash, cmf.AlgBcrypt)
	}
	return nonPortable(cmf.AlgSHA256, hash)
}

// serializedString returns the string under key in a PHP serialized array,
// e.g. a:1:{s:4:"hash";s:60:"$2y$...";}.
func serializedString(data, key string) (string, bool) {
	_, rest, ok := strings.Cut(data, "s:"+strconv.Itoa(len(key))+`:"`+key+`";s:`)
	if !ok {
		return "", false
	}
	size, rest, ok := strings.Cut(rest, `:"`)
	n, err := strconv.Atoi(size)
	if !ok || err != nil || n < 0 || n > len(rest) {
		return "", false
	}
	return rest[:n], true
}
