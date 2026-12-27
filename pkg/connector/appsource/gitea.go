package appsource

import (
	"encoding/base64"
	"encoding/hex"
	"math/bits"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// Gitea and Forgejo, their people and external logins. Their PBKDF2, Argon2,
// scrypt and bcrypt hashes are carried.
func init() {
	for _, name := range []string{"gitea", "forgejo"} {
		Register(App{
			Name: name,
			Query: func(d Dialect) string {
				// Organizations and bots share the table, under another type.
				return "SELECT id, name, full_name, email, passwd, passwd_hash_algo, salt, language, is_active, prohibit_login FROM " +
					d.Table("user") + " WHERE type = 0 ORDER BY id"
			},
			Related: func(d Dialect) string {
				return "SELECT user_id, provider, external_id FROM " + d.Table("external_login_user") + " ORDER BY user_id, provider"
			},
			User: giteaUser,
		})
	}
}

func giteaUser(row Record, logins []Record) Account {
	a := Account{
		ID: row.Get("id"), Username: row.Get("name"), Name: row.Get("full_name"), Email: row.Get("email"),
		Locale:          row.Get("language"),
		Blocked:         row.Bool("prohibit_login"),
		EmailUnverified: !row.Bool("is_active"),
		Password:        giteaPassword(row.Get("passwd"), row.Get("passwd_hash_algo"), row.Get("salt")),
	}
	for _, l := range logins {
		a.Links = append(a.Links, federated(l.Get("provider"), l.Get("external_id")))
	}
	return a
}

// giteaDefaults are the parameters a bare algorithm name, as stored before
// they were written with it, stands for.
var giteaDefaults = map[string]string{
	string(cmf.AlgPBKDF2): "10000$50",
	string(cmf.AlgArgon2): "2$65536$8$50",
	string(cmf.AlgScrypt): "65536$16$2$50",
}

// giteaPassword reads a hex hash and its salt, described by an algorithm
// written "name$parameters...".
func giteaPassword(hash, spec, salt string) *cmf.Password {
	if hash == "" {
		return nil
	}
	name, config, _ := strings.Cut(spec, "$")
	if name == "" {
		name = string(cmf.AlgPBKDF2)
	}
	if config == "" {
		config = giteaDefaults[name]
	}
	switch name {
	case string(cmf.AlgBcrypt):
		return modular(hash, cmf.AlgBcrypt)
	case string(cmf.AlgPBKDF2):
		return giteaDerived(hash, salt, cmf.AlgPBKDF2, config, 2, func(p []int, salt, key string) string {
			return "$pbkdf2-sha256$i=" + strconv.Itoa(p[0]) + "$" + salt + "$" + key
		})
	case string(cmf.AlgArgon2):
		return giteaDerived(hash, salt, cmf.AlgArgon2, config, 4, func(p []int, salt, key string) string {
			return "$argon2id$v=19$m=" + strconv.Itoa(p[1]) + ",t=" + strconv.Itoa(p[0]) + ",p=" + strconv.Itoa(p[2]) + "$" + salt + "$" + key
		})
	case string(cmf.AlgScrypt):
		return giteaDerived(hash, salt, cmf.AlgScrypt, config, 4, func(p []int, salt, key string) string {
			return "$scrypt$ln=" + strconv.Itoa(bits.Len(uint(p[0]))-1) + ",r=" + strconv.Itoa(p[1]) + ",p=" + strconv.Itoa(p[2]) + "$" + salt + "$" + key //nolint:gosec // n is positive
		})
	}
	return nonPortable(cmf.AlgPBKDF2, hash)
}

// giteaDerived writes a derived key as the self-describing string format
// returns, from the n integer parameters of config.
func giteaDerived(hash, salt string, alg cmf.Algorithm, config string, n int, format func(params []int, salt, key string) string) *cmf.Password {
	fields := strings.Split(config, "$")
	params := make([]int, 0, n)
	for _, f := range fields {
		v, err := strconv.Atoi(f)
		if err != nil || v < 1 {
			return nonPortable(alg, hash)
		}
		params = append(params, v)
	}
	key, err := hex.DecodeString(hash)
	if err != nil || len(params) != n {
		return nonPortable(alg, hash)
	}
	// Salts of before Gitea 1.14 are 10 characters used as such; later ones
	// are hex.
	saltBytes := []byte(salt)
	if len(salt) != 10 {
		if saltBytes, err = hex.DecodeString(salt); err != nil {
			return nonPortable(alg, hash)
		}
	}
	return modular(format(params, base64.RawStdEncoding.EncodeToString(saltBytes), base64.RawStdEncoding.EncodeToString(key)), alg)
}
