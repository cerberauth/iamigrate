package appsource

import (
	"encoding/base64"
	"errors"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
)

// Laravel, its users table as Breeze, Fortify, Jetstream and Sanctum use it.
// Its bcrypt and Argon2 hashes are carried.
func init() {
	Register(App{
		Name: "laravel",
		Query: func(d Dialect) string {
			return "SELECT * FROM " + d.Table(tableUsers) + " ORDER BY " + colID
		},
		User: laravelUser,
	})
	RegisterTarget(TargetApp{
		Name: "laravel", Users: tableUsers,
		Capabilities: connector.Capabilities{
			HashAlgorithms:     []cmf.Algorithm{cmf.AlgBcrypt, cmf.AlgArgon2},
			PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierEmail},
			LoginIdentifiers:   map[cmf.Identifier]int{cmf.IdentifierEmail: 1},
		},
		Key:       func(u cmf.User) (string, string) { return colEmail, lowerEmail(u) },
		Normalize: lowerIdentifier, LowerCase: true,
		Password: laravelPassword,
		// Laravel takes an empty hash for no password, and the column is
		// NOT NULL.
		NoPassword: func() any { return "" },
		Fill:       laravelFill,
		Read:       func(row Record) Account { return laravelUser(row, nil) },
	})
}

func laravelUser(row Record, _ []Record) Account {
	return Account{
		ID: row.Get(colID), Email: row.Get(colEmail), Name: row.Get(colName),
		// Soft deleted.
		Blocked:         row.Get(colDeletedAt) != "",
		EmailUnverified: unconfirmed(row, "email_verified_at"),
		Password:        modular(row.Get(colPassword), cmf.AlgBcrypt),
	}
}

func laravelFill(d *Draft) error {
	_, verified := d.Email()
	d.Set(colEmail, lowerEmail(d.User))
	d.SetName(colName)
	d.SetVerified("email_verified_at", colEmail, verified, d.Now, nil)
	d.SetPassword(colPassword)
	d.SetNew("created_at", d.Now)
	d.SetOptional("updated_at", d.Now)
	for _, l := range d.Links {
		d.Unlinked(l)
	}
	return d.SetBlocked(d.Now, colDeletedAt)
}

// laravelPassword returns a hash as PHP names it: Laravel refuses a bcrypt
// one under any other prefix than $2y$, as not being bcrypt.
func laravelPassword(p cmf.Password) (string, error) {
	if p.Algorithm == cmf.AlgBcrypt {
		return bcryptHash(p, "$2y$")
	}
	return argon2Hash(p, "argon2i", "argon2id")
}

// argon2Hash returns an Argon2 hash of one of variants, as a whole PHC string.
func argon2Hash(p cmf.Password, variants ...string) (string, error) {
	for _, v := range variants {
		rest, ok := strings.CutPrefix(p.PHCString, "$"+v+"$")
		if !ok {
			continue
		}
		// The variants only differ by their name.
		read, err := iamhash.Normalize("$argon2id$"+rest, iamhash.Hint{})
		if err == nil && read.Algorithm == cmf.AlgArgon2 && isBase64(read.Salt.Value) && isBase64(read.Hash.Value) {
			return p.PHCString, nil
		}
	}
	return "", errors.New("is not a PHC string of " + strings.Join(variants, " or "))
}

// isBase64 reports whether v is bytes as a PHC string writes them.
func isBase64(v string) bool {
	b, err := base64.RawStdEncoding.DecodeString(v)
	return err == nil && len(b) > 0
}
