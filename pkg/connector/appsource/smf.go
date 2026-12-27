package appsource

import (
	"html"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// SMF (Simple Machines Forum) 2.0 and 2.1. The SHA-1 of the lowercase member
// name and password that 2.0 accounts keep is carried; 2.1's bcrypt, over the
// same string, isn't.
func init() {
	Register(App{
		Name:   "smf",
		Prefix: "smf_",
		Query: func(d Dialect) string {
			return "SELECT id_member AS id, member_name, real_name, email_address, passwd, is_activated FROM " +
				d.Table("members") + " ORDER BY id_member"
		},
		User: smfUser,
	})
}

func smfUser(row Record, _ []Record) Account {
	// SMF stores names HTML-escaped, and hashes them so.
	member := row.Get("member_name")
	// A banned account adds 10 to its activation state, of which 0 awaits the
	// email's confirmation and 2 that of a new one.
	state, _ := strconv.Atoi(row.Get("is_activated"))
	return Account{
		ID: row.Get("id"), Username: html.UnescapeString(member), Email: row.Get("email_address"),
		Name: html.UnescapeString(row.Get("real_name")),
		// 3 awaits approval and 5 a parent's consent: neither signs in.
		Blocked:         state >= 10 || state == 3 || state == 5,
		EmailUnverified: state%10 == 0 || state%10 == 2,
		Password:        smfPassword(member, row.Get("passwd")),
	}
}

// asciiLower is PHP's strtolower, which leaves other letters than A to Z as
// they are.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func smfPassword(member, hash string) *cmf.Password {
	switch {
	case hash == "":
		return nil
	case strings.HasPrefix(hash, "$"):
		return nonPortable(cmf.AlgBcrypt, hash)
	}
	return digest(cmf.AlgSHA1, hash, asciiLower(member), cmf.SaltPrefix)
}
