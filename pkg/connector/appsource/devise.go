package appsource

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"golang.org/x/crypto/bcrypt"
)

// Devise (Rails), its users table. Its bcrypt hashes are carried, unless the
// application peppers them (config.pepper): give it as --app-secret to have
// those users reset theirs.
func init() {
	Register(App{
		Name: "devise",
		Query: func(d Dialect) string {
			// The columns depend on the modules the application enables.
			return "SELECT * FROM " + d.Table(tableUsers) + " ORDER BY " + colID
		},
		User: deviseUser,
		WithSecret: func(a *Account, _ string) {
			if a.Password != nil {
				a.Password = nonPortable(cmf.AlgBcrypt, a.Password.Hash.Value)
			}
		},
	})
	RegisterTarget(TargetApp{
		Name: "devise", Users: tableUsers,
		Capabilities: connector.Capabilities{
			HashAlgorithms:     []cmf.Algorithm{cmf.AlgBcrypt},
			PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierEmail},
			LoginIdentifiers:   map[cmf.Identifier]int{cmf.IdentifierEmail: 1},
		},
		Key:       func(u cmf.User) (string, string) { return colEmail, lowerEmail(u) },
		Normalize: lowerIdentifier, LowerCase: true,
		Password: func(p cmf.Password) (string, error) { return bcryptHash(p, "") },
		// The default of the column, which Devise takes for no password.
		NoPassword: func() any { return "" },
		Fill:       deviseFill,
		Read:       func(row Record) Account { return deviseUser(row, nil) },
	})
}

// forever is when a lock ends for an application that has them expire.
var forever = time.Date(9999, time.December, 31, 0, 0, 0, 0, time.UTC)

// deviseFill sets the columns of the modules the application enables.
func deviseFill(d *Draft) error {
	_, verified := d.Email()
	d.Set(colEmail, lowerEmail(d.User))
	d.SetPassword("encrypted_password")
	d.SetVerified("confirmed_at", colEmail, verified, d.Now, nil)
	d.SetOptional(colUsername, orNull(d.User.Username))
	d.SetName(colName)
	d.SetOptional(colFirstName, orNull(d.User.Profile.GivenName))
	d.SetOptional(colLastName, orNull(d.User.Profile.FamilyName))
	d.SetNew("created_at", d.Now)
	d.SetOptional("updated_at", d.Now)
	// Lockable's lock ends after unlock_in, counted from locked_at.
	blocked := d.Now
	if d.Has("locked_at") {
		blocked = forever
	}
	if err := d.SetBlocked(blocked, "locked_at", "discarded_at", colDeletedAt); err != nil {
		return err
	}
	// Omniauthable keeps one provider per user.
	for i, l := range d.Links {
		if i > 0 || !d.Has("provider") || !d.Has("uid") {
			d.Unlinked(l)
			continue
		}
		d.SetLogin("provider", "uid", l)
	}
	return nil
}

// orNull is v, or NULL when it is empty.
func orNull(v string) any {
	if v == "" {
		return nil
	}
	return v
}

// bcryptBase64 is the encoding of a bcrypt hash's salt and digest.
var bcryptBase64 = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding)

func isBcrypt(v string) bool {
	const salt, digest, size = 7, 29, 60
	if len(v) != size || !strings.ContainsRune("aby", rune(v[2])) || v[salt-1] != '$' {
		return false
	}
	_, costErr := bcrypt.Cost([]byte(v))
	_, saltErr := bcryptBase64.DecodeString(v[salt:digest])
	_, digestErr := bcryptBase64.DecodeString(v[digest:])
	return costErr == nil && saltErr == nil && digestErr == nil
}

// bcryptHash returns a bcrypt hash, under another version prefix if one is
// given: $2a$, $2b$ and $2y$ hashes are computed alike.
func bcryptHash(p cmf.Password, prefix string) (string, error) {
	v := p.Hash.Value
	if p.Algorithm != cmf.AlgBcrypt || !isBcrypt(v) {
		return "", fmt.Errorf("is not a $2a$, $2b$ or $2y$ bcrypt hash")
	}
	if prefix != "" {
		v = prefix + v[len("$2a$"):]
	}
	return v, nil
}

func deviseUser(row Record, _ []Record) Account {
	a := Account{
		ID: row.Get(colID), Email: row.Get(colEmail), Username: row.Get(colUsername), Name: row.Get(colName),
		GivenName: row.Get(colFirstName), FamilyName: row.Get(colLastName),
		// Lockable, and the usual soft deletions.
		Blocked:         row.Get("locked_at") != "" || row.Get(colDeletedAt) != "" || row.Get("discarded_at") != "",
		EmailUnverified: unconfirmed(row, "confirmed_at"),
		Password:        modular(row.Get("encrypted_password"), cmf.AlgBcrypt),
	}
	// Omniauthable keeps one provider per user.
	if provider, uid := row.Get("provider"), row.Get("uid"); provider != "" && provider != colEmail && uid != "" {
		a.Links = append(a.Links, federated(provider, uid))
	}
	return a
}
