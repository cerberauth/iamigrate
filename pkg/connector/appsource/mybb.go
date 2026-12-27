package appsource

import "github.com/cerberauth/iamigrate/pkg/cmf"

// The user groups MyBB installs for accounts awaiting activation and banned
// ones.
const (
	mybbAwaitingActivation = "5"
	mybbBanned             = "7"
)

// MyBB 1.8. Its md5(md5(salt) + md5(password)) hashes aren't carried; the
// salt is kept with each, for a hook to use.
func init() {
	Register(App{
		Name:   "mybb",
		Prefix: "mybb_",
		Query: func(d Dialect) string {
			return "SELECT uid AS id, username, email, password, salt, usergroup FROM " + d.Table("users") + " ORDER BY uid"
		},
		User: mybbUser,
	})
}

func mybbUser(row Record, _ []Record) Account {
	password := nonPortable(cmf.AlgMD5, row.Get("password"))
	if salt := row.Get("salt"); password != nil && salt != "" {
		password.Salt = &cmf.SaltValue{Value: salt, Encoding: cmf.EncodingUTF8}
	}
	group := row.Get("usergroup")
	return Account{
		ID: row.Get("id"), Username: row.Get("username"), Email: row.Get("email"),
		Blocked:         group == mybbBanned,
		EmailUnverified: group == mybbAwaitingActivation,
		Password:        password,
	}
}
