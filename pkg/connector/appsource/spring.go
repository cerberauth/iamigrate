package appsource

import (
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
)

// Spring Security's JdbcUserDetailsManager tables, users and authorities. The
// username is the source ID, and its authorities are kept in app_metadata.
func init() {
	Register(App{
		Name: "spring-security",
		Query: func(d Dialect) string {
			return "SELECT username AS id, username, password, enabled FROM " + d.Table("users") + " ORDER BY username"
		},
		Related: func(d Dialect) string {
			return "SELECT username AS user_id, authority FROM " + d.Table("authorities") + " ORDER BY username, authority"
		},
		User: springUser,
	})
}

func springUser(row Record, authorities []Record) Account {
	names := make([]string, len(authorities))
	for i, a := range authorities {
		names[i] = a.Get("authority")
	}
	password, reset := springPassword(row.Get("password"))
	return Account{
		ID: row.Get(colID), Username: row.Get("username"),
		Blocked:  !row.Bool("enabled"),
		Password: password, ResetRequired: reset,
		Metadata: map[string]string{"authorities": strings.Join(names, ",")},
	}
}

// springPBKDF2 are the parameters Pbkdf2PasswordEncoder's {pbkdf2} ids stand
// for, which its hashes don't record.
var springPBKDF2 = map[string]struct {
	digest          string
	saltLen, rounds int
}{
	"pbkdf2":                     {string(cmf.AlgSHA1), 8, 185000},
	"pbkdf2@SpringSecurity_v5_8": {string(cmf.AlgSHA256), 16, 310000},
}

// springPassword reads a DelegatingPasswordEncoder's "{id}hash", or the bare
// bcrypt of a BCryptPasswordEncoder. A value that may be a password in clear
// is left out, and reset is set.
func springPassword(v string) (password *cmf.Password, reset bool) {
	id, hash, ok := strings.Cut(strings.TrimPrefix(v, "{"), "}")
	if !ok || !strings.HasPrefix(v, "{") {
		if p := modular(v, cmf.AlgBcrypt); p != nil && p.Portable {
			return p, false
		}
		return nil, v != ""
	}
	switch name, _, _ := strings.Cut(id, "@"); name {
	case "noop":
		return nil, true
	case "bcrypt", "argon2":
		return modular(hash, cmf.AlgBcrypt), false
	case "scrypt":
		return springScrypt(hash), false
	case "pbkdf2":
		params, known := springPBKDF2[id]
		raw, err := hex.DecodeString(hash)
		if !known || err != nil || len(raw) <= params.saltLen {
			return nonPortable(cmf.AlgPBKDF2, v), false
		}
		return pbkdf2Password(params.digest, params.rounds, raw[:params.saltLen], raw[params.saltLen:]), false
	case "MD5":
		return springDigest(cmf.AlgMD5, hash), false
	case "MD4":
		return springDigest(cmf.AlgMD4, hash), false
	case "SHA-1":
		return springDigest(cmf.AlgSHA1, hash), false
	case "SHA-256":
		return springDigest(cmf.AlgSHA256, hash), false
	case "ldap":
		if p, err := iamhash.Normalize(hash, iamhash.Hint{}); err == nil {
			return &p, false
		}
		return nil, true
	case string(cmf.AlgSHA256):
		// StandardPasswordEncoder's iterated SHA-256.
		return nonPortable(cmf.AlgSHA256, v), false
	}
	// An encoder of the application's own, which may not hash.
	return nil, true
}

// springDigest reads MessageDigestPasswordEncoder's "{salt}hex", the salt,
// braces included, hashed after the password.
func springDigest(alg cmf.Algorithm, v string) *cmf.Password {
	salt := ""
	if end := strings.Index(v, "}"); strings.HasPrefix(v, "{") && end > 0 {
		salt, v = v[:end+1], v[end+1:]
	}
	return digest(alg, v, salt, cmf.SaltSuffix)
}

// springScrypt reads SCryptPasswordEncoder's "$params$salt$hash", params
// packing log2(N), r and p in hex.
func springScrypt(v string) *cmf.Password {
	parts := strings.Split(v, "$")
	if len(parts) != 4 {
		return nonPortable(cmf.AlgScrypt, v)
	}
	params, err := strconv.ParseUint(parts[1], 16, 32)
	if err != nil {
		return nonPortable(cmf.AlgScrypt, v)
	}
	return modular("$scrypt$ln="+strconv.FormatUint(params>>16, 10)+",r="+strconv.FormatUint(params>>8&0xff, 10)+
		",p="+strconv.FormatUint(params&0xff, 10)+"$"+parts[2]+"$"+parts[3], cmf.AlgScrypt)
}
