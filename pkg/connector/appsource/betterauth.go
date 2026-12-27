package appsource

import (
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
)

// betterAuthAccounts is the table of the ways each user signs in: provider
// accounts, and the password under the provider betterAuthCredential.
const (
	betterAuthAccounts   = "account"
	betterAuthProvider   = "providerId"
	betterAuthCredential = "credential"
)

// Better Auth, the user and account tables of its core schema, and the
// columns its username, phone number and admin plugins add.
func init() {
	RegisterTarget(TargetApp{
		Name: "better-auth", Users: "user", Tables: []string{betterAuthAccounts},
		Owned: map[string]string{betterAuthAccounts: "userId"},
		Capabilities: connector.Capabilities{
			HashAlgorithms:     []cmf.Algorithm{cmf.AlgBcrypt, cmf.AlgArgon2, cmf.AlgScrypt},
			SupportsCustomID:   true,
			PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierEmail},
			LoginIdentifiers:   map[cmf.Identifier]int{cmf.IdentifierEmail: 1, cmf.IdentifierUsername: 1, cmf.IdentifierPhone: 1},
		},
		Key:       func(u cmf.User) (string, string) { return colEmail, lowerEmail(u) },
		Normalize: lowerIdentifier, LowerCase: true,
		Password: betterAuthHash,
		// Such a user has no credential account.
		NoPassword:  func() any { return nil },
		PasswordRow: &Related{Table: betterAuthAccounts, Key: []Value{{betterAuthProvider, betterAuthCredential}}},
		Fill:        betterAuthFill,
		Read: func(row Record) Account {
			return Account{ID: row.Get(colID), Email: row.Get(colEmail), Username: row.Get(colUsername), Blocked: row.Bool("banned")}
		},
		SQLiteTime: "2006-01-02T15:04:05.000Z",
	})
}

func betterAuthFill(d *Draft) error {
	_, verified := d.Email()
	d.Set(colEmail, lowerEmail(d.User))
	d.SetVerified("emailVerified", colEmail, verified, true, false)
	d.SetName(colName)
	d.SetOptional("image", orNull(d.User.Profile.Picture))
	d.SetNew("createdAt", d.Now)
	d.Set("updatedAt", d.Now)

	if d.SetOptional(colUsername, orNull(strings.ToLower(d.User.Username))) {
		d.SetOptional("displayUsername", orNull(d.User.Username))
	} else {
		d.Drop(cmf.IdentifierUsername, d.User.Username)
	}
	if len(d.User.Phones) > 0 {
		phone := d.User.Phones[0]
		if d.SetOptional("phoneNumber", phone.Value) {
			d.SetVerified("phoneNumberVerified", "phoneNumber", phone.Verified, true, false)
		} else {
			d.Drop(cmf.IdentifierPhone, phone.Value)
		}
	}

	created := []Value{{colID, NewID}, {"createdAt", d.Now}}
	if d.HasPassword {
		d.Relate(Related{
			Table: betterAuthAccounts, PerUser: true,
			Key:     []Value{{betterAuthProvider, betterAuthCredential}},
			Values:  []Value{{"accountId", UserID}, {colPassword, d.Password}, {"updatedAt", d.Now}},
			Created: created,
		})
	}
	for _, l := range d.Links {
		d.Relate(Related{
			Table:   betterAuthAccounts,
			Key:     []Value{{betterAuthProvider, l.Provider}, {"accountId", l.Subject}},
			Values:  []Value{{"updatedAt", d.Now}},
			Created: created,
			What:    "the " + l.Provider + " account " + l.Subject,
		})
	}

	// A ban with an end in the past is none.
	if d.User.Blocked {
		if d.Has("banExpires") {
			d.Set("banExpires", nil)
		}
		return d.SetBlocked(true, "banned")
	}
	d.SetNew("banned", false)
	return nil
}

// The parameters of Better Auth's own scrypt, which its hashes don't record.
const (
	betterAuthCost, betterAuthBlock = 16384, 16
	betterAuthKey                   = 64
)

// betterAuthHash writes Better Auth's own scrypt as "salt:hash", the salt
// used as the text it is, and any other hash as is, for the verify function
// the application configures.
func betterAuthHash(p cmf.Password) (string, error) {
	switch p.Algorithm {
	case cmf.AlgBcrypt:
		return bcryptHash(p, "")
	case cmf.AlgArgon2:
		return argon2Hash(p, "argon2id", "argon2i", "argon2d")
	}
	d, err := readDerived(p)
	if err != nil {
		return "", err
	}
	if d.n != betterAuthCost || d.r != betterAuthBlock || d.p != 1 || len(d.key) != betterAuthKey ||
		len(d.salt) == 0 || !utf8.Valid(d.salt) || strings.ContainsAny(string(d.salt), ":\x00") {
		return "", errors.New("needs Better Auth's own parameters (N=16384, r=16, p=1, a hash of 64 bytes) and a text salt")
	}
	return string(d.salt) + ":" + hex.EncodeToString(d.key), nil
}
