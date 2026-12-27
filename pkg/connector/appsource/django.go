package appsource

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"golang.org/x/text/unicode/norm"
)

// Django's auth_user table. Its PBKDF2, Argon2, bcrypt, scrypt and salted
// MD5 and SHA-1 hashes are carried; bcrypt_sha256 isn't.
func init() {
	Register(App{
		Name: "django",
		Query: func(d Dialect) string {
			return "SELECT id, username, email, password, first_name, last_name, is_active FROM " + d.Table("auth_user") + " ORDER BY id"
		},
		User: djangoUser,
	})
	RegisterTarget(TargetApp{
		Name: "django", Users: "auth_user",
		Capabilities: connector.Capabilities{
			HashAlgorithms:     []cmf.Algorithm{cmf.AlgPBKDF2, cmf.AlgArgon2, cmf.AlgBcrypt, cmf.AlgScrypt},
			PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierUsername, cmf.IdentifierEmail},
			LoginIdentifiers:   map[cmf.Identifier]int{cmf.IdentifierUsername: 1, cmf.IdentifierEmail: 1},
		},
		Key:        func(u cmf.User) (string, string) { return colUsername, djangoUsername(login(u)) },
		Normalize:  djangoUsername,
		Password:   djangoHash,
		NoPassword: djangoNoPassword,
		Fill:       djangoFill,
		Read:       func(row Record) Account { return djangoUser(row, nil) },
	})
}

func djangoUser(row Record, _ []Record) Account {
	return Account{
		ID: row.Get(colID), Username: row.Get(colUsername), Email: row.Get(colEmail),
		GivenName: row.Get(colFirstName), FamilyName: row.Get(colLastName),
		Blocked:  !row.Bool("is_active"),
		Password: djangoPassword(row.Get(colPassword)),
	}
}

// djangoUsername is what AbstractBaseUser.normalize_username makes of v, as
// the sign-in form does.
func djangoUsername(v string) string { return norm.NFKC.String(v) }

func djangoFill(d *Draft) error {
	email, _ := d.Email()
	d.Set(colUsername, djangoUsername(login(d.User)))
	d.SetText(colEmail, email)
	d.SetPassword(colPassword)
	for column, name := range map[string]string{colFirstName: d.User.Profile.GivenName, colLastName: d.User.Profile.FamilyName} {
		if d.Has(column) {
			d.SetText(column, name)
		}
	}
	d.SetActive("is_active", true, false)
	d.SetNew("is_staff", false)
	d.SetNew("is_superuser", false)
	d.SetNew("date_joined", d.Now)
	for _, l := range d.Links {
		d.Unlinked(l)
	}
	return nil
}

// djangoNoPassword is the hash of no known password. Django's own mark of an
// unusable password would keep the user from resetting it.
func djangoNoPassword() any {
	random := make([]byte, 48)
	_, _ = rand.Read(random) // never fails
	return "pbkdf2_sha256$1000000$" + hex.EncodeToString(random[:16]) + "$" + base64.StdEncoding.EncodeToString(random[16:])
}

// The limits of Django's hashers: the memory OpenSSL lets scrypt use, and
// the size of its hashes. djangoPasswordSize is the length of the column.
const (
	djangoScryptMemory = 32 << 20
	djangoScryptKey    = 64
	djangoPasswordSize = 128
)

// djangoHash writes a hash as "algorithm$...", the way djangoPassword reads
// it.
func djangoHash(p cmf.Password) (string, error) {
	hash, err := djangoEncode(p)
	if err == nil && len(hash) > djangoPasswordSize {
		return "", fmt.Errorf("is longer than the %d characters Django stores", djangoPasswordSize)
	}
	return hash, err
}

func djangoEncode(p cmf.Password) (string, error) {
	switch p.Algorithm {
	case cmf.AlgArgon2:
		hash, err := argon2Hash(p, "argon2id", "argon2i", "argon2d")
		return "argon2" + hash, err
	case cmf.AlgBcrypt:
		hash, err := bcryptHash(p, "$2b$")
		return "bcrypt$" + hash, err
	}
	d, err := readDerived(p)
	if err != nil {
		return "", err
	}
	salt, err := d.textSalt()
	if err != nil {
		return "", err
	}
	key := base64.StdEncoding.EncodeToString(d.key)
	if p.Algorithm == cmf.AlgScrypt {
		if len(d.key) != djangoScryptKey || 128*d.r*(d.n+d.p+2) > djangoScryptMemory {
			return "", fmt.Errorf("needs a hash of %d bytes, and parameters that take less than 32 MiB", djangoScryptKey)
		}
		return fmt.Sprintf("scrypt$%d$%s$%d$%d$%s", d.n, salt, d.r, d.p, key), nil
	}
	size := map[string]int{string(cmf.AlgSHA1): 20, string(cmf.AlgSHA256): 32}[d.digest]
	if size == 0 || len(d.key) != size {
		return "", errors.New("needs a SHA-1 or SHA-256 digest, and a hash of its size")
	}
	return fmt.Sprintf("pbkdf2_%s$%d$%s$%s", d.digest, d.rounds, salt, key), nil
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
