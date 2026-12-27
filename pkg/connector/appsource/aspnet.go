package appsource

import (
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// ASP.NET Core Identity, its AspNetUsers table and external logins. Both
// versions of its PBKDF2 hashes are carried.
func init() {
	Register(App{
		Name: "aspnet-identity",
		Query: func(d Dialect) string {
			return "SELECT " + aspnetColumns(d, "Id", "UserName", "Email", "EmailConfirmed", "PhoneNumber",
				"PhoneNumberConfirmed", "PasswordHash", "LockoutEnabled", "LockoutEnd") +
				" FROM " + d.Table("AspNetUsers") + " ORDER BY " + d.Quote("Id")
		},
		Related: func(d Dialect) string {
			return "SELECT " + d.Quote("UserId") + " AS user_id, " + aspnetColumns(d, "LoginProvider", "ProviderKey") +
				" FROM " + d.Table("AspNetUserLogins") + " ORDER BY " + d.Quote("UserId") + ", " + d.Quote("LoginProvider")
		},
		User: aspnetUser,
	})
}

func aspnetColumns(d Dialect, names ...string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = d.Quote(n)
	}
	return strings.Join(quoted, ", ")
}

func aspnetUser(row Record, logins []Record) Account {
	a := Account{
		ID: row.Get("Id"), Username: row.Get("UserName"), Email: row.Get("Email"),
		EmailUnverified: !row.Bool("EmailConfirmed"),
		Phone:           row.Get("PhoneNumber"), PhoneVerified: row.Bool("PhoneNumberConfirmed"),
		Blocked:  row.Bool("LockoutEnabled") && future(row.Get("LockoutEnd")),
		Password: aspnetPassword(row.Get("PasswordHash")),
	}
	for _, l := range logins {
		a.Links = append(a.Links, federated(l.Get("LoginProvider"), l.Get("ProviderKey")))
	}
	return a
}

// future reports whether v is a time still to come.
func future(v string) bool {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.After(time.Now())
		}
	}
	return false
}

// The sizes of PasswordHasher's formats.
const (
	aspnetV2Size, aspnetSalt     = 49, 16
	aspnetV2Rounds, aspnetHeader = 1000, 13
)

// aspnetPassword reads PasswordHasher's base64: a version byte, 0 for
// PBKDF2-SHA1 of 1000 iterations, 1 for the digest, iterations and salt
// length it then states, followed by the salt and the hash.
func aspnetPassword(v string) *cmf.Password {
	if v == "" {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nonPortable(cmf.AlgPBKDF2, v)
	}
	switch {
	case len(raw) == aspnetV2Size && raw[0] == 0:
		return pbkdf2Password(string(cmf.AlgSHA1), aspnetV2Rounds, raw[1:1+aspnetSalt], raw[1+aspnetSalt:])
	case len(raw) > aspnetHeader && raw[0] == 1:
		digests := []string{string(cmf.AlgSHA1), string(cmf.AlgSHA256), string(cmf.AlgSHA512)}
		prf := binary.BigEndian.Uint32(raw[1:])
		rounds := binary.BigEndian.Uint32(raw[5:])
		size := uint64(binary.BigEndian.Uint32(raw[9:]))
		if int(prf) < len(digests) && uint64(len(raw)) > aspnetHeader+size {
			return pbkdf2Password(digests[prf], int(rounds), raw[aspnetHeader:aspnetHeader+size], raw[aspnetHeader+size:])
		}
	}
	return nonPortable(cmf.AlgPBKDF2, v)
}

func pbkdf2Password(digestName string, rounds int, salt, key []byte) *cmf.Password {
	return modular("$pbkdf2-"+digestName+"$i="+strconv.Itoa(rounds)+"$"+
		base64.RawStdEncoding.EncodeToString(salt)+"$"+base64.RawStdEncoding.EncodeToString(key), cmf.AlgPBKDF2)
}
