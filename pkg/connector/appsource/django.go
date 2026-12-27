package appsource

import (
	"encoding/base64"
	"math/bits"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// Django's auth_user table. Its PBKDF2, Argon2, bcrypt, scrypt and salted
// MD5 and SHA-1 hashes are carried; bcrypt_sha256 isn't.
func init() {
	Register(App{
		Name: "django",
		Query: func(d Dialect) string {
			return "SELECT id, username, email, password, first_name, last_name, is_active FROM " + d.Table("auth_user") + " ORDER BY id"
		},
		User: func(row Record, _ []Record) Account {
			return Account{
				ID: row.Get(colID), Username: row.Get("username"), Email: row.Get(colEmail),
				GivenName: row.Get("first_name"), FamilyName: row.Get("last_name"),
				Blocked:  !row.Bool("is_active"),
				Password: djangoPassword(row.Get("password")),
			}
		},
	})
}

// djangoPassword reads "algorithm$...".
func djangoPassword(v string) *cmf.Password {
	// An unusable password starts with "!": the user never had one.
	if v == "" || strings.HasPrefix(v, "!") {
		return nil
	}
	algorithm, rest, ok := strings.Cut(v, "$")
	if !ok {
		return digest(cmf.AlgMD5, v, "", "")
	}
	fields := strings.Split(rest, "$")
	switch {
	case algorithm == "argon2":
		return modular("$"+rest, cmf.AlgArgon2)
	case algorithm == "bcrypt":
		return modular(rest, cmf.AlgBcrypt)
	case algorithm == "bcrypt_sha256":
		return nonPortable(cmf.AlgBcrypt, v)
	case strings.HasPrefix(algorithm, "pbkdf2_") && len(fields) == 3:
		// iterations$salt$hash, the salt used as written.
		return modular("$pbkdf2-"+strings.TrimPrefix(algorithm, "pbkdf2_")+"$i="+fields[0]+"$"+
			base64.RawStdEncoding.EncodeToString([]byte(fields[1]))+"$"+fields[2], cmf.AlgPBKDF2)
	case algorithm == "scrypt" && len(fields) == 5:
		// n$salt$r$p$hash
		n, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil || n < 2 {
			break
		}
		return modular("$scrypt$ln="+strconv.Itoa(bits.Len64(n)-1)+",r="+fields[2]+",p="+fields[3]+"$"+
			base64.RawStdEncoding.EncodeToString([]byte(fields[1]))+"$"+fields[4], cmf.AlgScrypt)
	case (algorithm == "md5" || algorithm == string(cmf.AlgSHA1)) && len(fields) == 2:
		return digest(cmf.Algorithm(algorithm), fields[1], fields[0], cmf.SaltPrefix)
	}
	return nonPortable(cmf.AlgPBKDF2, v)
}
