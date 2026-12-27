package appsource

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
)

// Spring Security's JdbcUserDetailsManager tables, users and authorities. The
// username is the source ID, and its authorities are kept in app_metadata.
func init() {
	Register(App{
		Name: "spring-security",
		Query: func(d Dialect) string {
			return "SELECT username AS id, username, password, enabled FROM " + d.Table(tableUsers) + " ORDER BY username"
		},
		Related: func(d Dialect) string {
			return "SELECT username AS user_id, authority FROM " + d.Table(springAuthoritiesTable) + " ORDER BY username, authority"
		},
		User: springUser,
	})
	RegisterTarget(TargetApp{
		Name: "spring-security", Users: tableUsers, ID: colUsername, Tables: []string{springAuthoritiesTable},
		Owned: map[string]string{springAuthoritiesTable: colUsername},
		Capabilities: connector.Capabilities{
			HashAlgorithms:     []cmf.Algorithm{cmf.AlgBcrypt, cmf.AlgArgon2, cmf.AlgPBKDF2, cmf.AlgScrypt},
			PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierUsername, cmf.IdentifierEmail},
			LoginIdentifiers:   map[cmf.Identifier]int{cmf.IdentifierUsername: 1, cmf.IdentifierEmail: 1},
		},
		Key:      func(u cmf.User) (string, string) { return colUsername, login(u) },
		Password: springHash,
		// No password matches what isn't a bcrypt hash.
		NoPassword: func() any { return springNoPassword },
		Fill:       springFill,
		Read:       func(row Record) Account { return springUser(row, nil) },
		Validate: func(u cmf.User, add func(field, rule, value string)) {
			if len(springAuthorities(u)) == 0 {
				add("app_metadata.authorities", noAuthorities, "")
			}
		},
	})
}

// springAuthoritiesTable is the table of authorities, and the metadata key
// they are kept under.
const springAuthoritiesTable = "authorities"

// springNoPassword is what a user without a password has.
const springNoPassword = "{bcrypt}!"

const noAuthorities = "needs an authority: Spring Security refuses a user without any"

// springAuthorities are the authorities of u, as springUser keeps them or as
// a list.
func springAuthorities(u cmf.User) []string {
	var names []string
	switch v := u.AppMetadata[springAuthoritiesTable].(type) {
	case string:
		names = strings.Split(v, ",")
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok {
				names = append(names, s)
			}
		}
	}
	var out []string
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func springFill(d *Draft) error {
	authorities := springAuthorities(d.User)
	if len(authorities) == 0 {
		return untranslatable("app_metadata.authorities: %s", noAuthorities)
	}
	name := login(d.User)
	d.Set(colUsername, name)
	d.SetPassword(colPassword)
	d.SetActive("enabled", true, false)
	for _, a := range authorities {
		d.Relate(Related{Table: springAuthoritiesTable, PerUser: true, Key: []Value{{"authority", a}}})
	}
	// The table has no other place for them.
	if email, _ := d.Email(); email != name {
		d.Drop(cmf.IdentifierEmail, email)
	}
	if d.User.Username != name {
		d.Drop(cmf.IdentifierUsername, d.User.Username)
	}
	for _, l := range d.Links {
		d.Unlinked(l)
	}
	return nil
}

// springKey is the size in bytes of the PBKDF2 and scrypt hashes of the
// DelegatingPasswordEncoder's encoders.
const springKey = 32

// springHash writes a hash as "{id}hash", the way springPassword reads it.
func springHash(p cmf.Password) (string, error) {
	switch p.Algorithm {
	case cmf.AlgBcrypt:
		hash, err := bcryptHash(p, "")
		return "{bcrypt}" + hash, err
	case cmf.AlgArgon2:
		hash, err := argon2Hash(p, "argon2id", "argon2i", "argon2d")
		return "{argon2}" + hash, err
	}
	d, err := readDerived(p)
	if err != nil {
		return "", err
	}
	if len(d.key) != springKey {
		return "", fmt.Errorf("needs a hash of %d bytes", springKey)
	}
	if p.Algorithm == cmf.AlgPBKDF2 {
		for id, params := range springPBKDF2 {
			if d.digest == params.digest && d.rounds == params.rounds && len(d.salt) == params.saltLen {
				return "{" + id + "}" + hex.EncodeToString(append(slices.Clone(d.salt), d.key...)), nil
			}
		}
		return "", errors.New("needs the digest, iterations and salt size of one of Spring Security's own encoders")
	}
	if d.n < 2 || d.n&(d.n-1) != 0 || d.r > 0xff || d.p > 0xff {
		return "", errors.New("has parameters Spring Security can't store")
	}
	packed := uint64(bits.Len(uint(d.n))-1)<<16 | uint64(d.r)<<8 | uint64(d.p) //nolint:gosec // positive, by readDerived
	return "{scrypt}$" + strconv.FormatUint(packed, 16) + "$" + base64.StdEncoding.EncodeToString(d.salt) + "$" + base64.StdEncoding.EncodeToString(d.key), nil
}

func springUser(row Record, authorities []Record) Account {
	names := make([]string, len(authorities))
	for i, a := range authorities {
		names[i] = a.Get("authority")
	}
	password, reset := springPassword(row.Get(colPassword))
	return Account{
		ID: row.Get(colID), Username: row.Get(colUsername),
		Blocked:  !row.Bool("enabled"),
		Password: password, ResetRequired: reset,
		Metadata: map[string]string{springAuthoritiesTable: strings.Join(names, ",")},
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
	if v == springNoPassword {
		return nil, false
	}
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
