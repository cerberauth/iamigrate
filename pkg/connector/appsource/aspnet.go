package appsource

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/google/uuid"
	"golang.org/x/text/unicode/norm"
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
				" FROM " + d.Table(aspnetLogins) + " ORDER BY " + d.Quote("UserId") + ", " + d.Quote("LoginProvider")
		},
		User: aspnetUser,
	})
	RegisterTarget(TargetApp{
		Name: "aspnet-identity", Users: "AspNetUsers", Tables: []string{aspnetLogins},
		Owned: map[string]string{aspnetLogins: "UserId"},
		Capabilities: connector.Capabilities{
			HashAlgorithms:     []cmf.Algorithm{cmf.AlgPBKDF2},
			SupportsCustomID:   true,
			PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierUsername, cmf.IdentifierEmail},
			LoginIdentifiers:   map[cmf.Identifier]int{cmf.IdentifierUsername: 1, cmf.IdentifierEmail: 1},
		},
		Key:        func(u cmf.User) (string, string) { return "NormalizedUserName", aspnetNormalize(login(u)) },
		Normalize:  aspnetNormalize,
		Password:   aspnetHash,
		NoPassword: func() any { return nil },
		Fill:       aspnetFill,
		Read:       func(row Record) Account { return aspnetUser(row, nil) },
		SQLiteTime: "2006-01-02 15:04:05-07:00",
	})
}

// aspnetNormalize is UpperInvariantLookupNormalizer, what users are looked
// up by. .NET's invariant culture has no upper case for the dotless i.
func aspnetNormalize(v string) string {
	return strings.Map(func(r rune) rune {
		if r == 'ı' {
			return r
		}
		return unicode.ToUpper(r)
	}, norm.NFC.String(v))
}

func aspnetFill(d *Draft) error {
	email, verified := d.Email()
	name := login(d.User)
	d.Set("UserName", name)
	d.Set("NormalizedUserName", aspnetNormalize(name))
	d.SetOptional("Email", orNull(email))
	d.SetOptional("NormalizedEmail", orNull(aspnetNormalize(email)))
	// Identity throws when it looks up an email that two users have.
	d.Unique("NormalizedEmail")
	d.SetVerified("EmailConfirmed", "Email", verified, true, false)
	phone := cmf.Contact{}
	if len(d.User.Phones) > 0 {
		phone = d.User.Phones[0]
	}
	d.SetOptional("PhoneNumber", orNull(phone.Value))
	d.SetVerified("PhoneNumberConfirmed", "PhoneNumber", phone.Verified, true, false)
	d.SetPassword("PasswordHash")
	// A new password signs the sessions of the former one out.
	if d.HasPassword {
		d.Set("SecurityStamp", uuid.NewString())
	} else {
		d.SetNew("SecurityStamp", uuid.NewString())
	}
	d.Set("ConcurrencyStamp", uuid.NewString())
	d.SetNew("TwoFactorEnabled", false)
	d.SetNew("AccessFailedCount", 0)
	if d.User.Blocked {
		d.Set("LockoutEnabled", true)
	} else {
		d.SetNew("LockoutEnabled", true)
	}
	for _, l := range d.Links {
		d.Relate(Related{
			Table:   aspnetLogins,
			Key:     []Value{{"LoginProvider", l.Provider}, {"ProviderKey", l.Subject}},
			Created: []Value{{"ProviderDisplayName", l.Provider}},
			What:    "the " + l.Provider + " login " + l.Subject,
		})
	}
	return d.SetBlocked(forever, "LockoutEnd")
}

// aspnetDigests are PasswordHasher's digests, by the number it gives them.
var aspnetDigests = []string{string(cmf.AlgSHA1), string(cmf.AlgSHA256), string(cmf.AlgSHA512)}

// aspnetHash writes a PBKDF2 hash as version 3 of PasswordHasher does (see
// aspnetPassword).
func aspnetHash(p cmf.Password) (string, error) {
	d, err := readDerived(p)
	if err != nil {
		return "", err
	}
	prf := slices.Index(aspnetDigests, d.digest)
	if prf < 0 || len(d.salt) < aspnetSalt || len(d.key) < aspnetSalt {
		return "", fmt.Errorf("needs a SHA-1, SHA-256 or SHA-512 digest, and a salt and a hash of %d bytes or more", aspnetSalt)
	}
	raw := []byte{1}
	for _, n := range []int{prf, d.rounds, len(d.salt)} {
		raw = binary.BigEndian.AppendUint32(raw, uint32(n)) //nolint:gosec // checked by readDerived, and lengths
	}
	return base64.StdEncoding.EncodeToString(append(append(raw, d.salt...), d.key...)), nil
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

// aspnetLogins is the table of external logins.
const aspnetLogins = "AspNetUserLogins"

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
		prf := binary.BigEndian.Uint32(raw[1:])
		rounds := binary.BigEndian.Uint32(raw[5:])
		size := uint64(binary.BigEndian.Uint32(raw[9:]))
		if int(prf) < len(aspnetDigests) && uint64(len(raw)) > aspnetHeader+size {
			return pbkdf2Password(aspnetDigests[prf], int(rounds), raw[aspnetHeader:aspnetHeader+size], raw[aspnetHeader+size:])
		}
	}
	return nonPortable(cmf.AlgPBKDF2, v)
}

func pbkdf2Password(digestName string, rounds int, salt, key []byte) *cmf.Password {
	return modular("$pbkdf2-"+digestName+"$i="+strconv.Itoa(rounds)+"$"+
		base64.RawStdEncoding.EncodeToString(salt)+"$"+base64.RawStdEncoding.EncodeToString(key), cmf.AlgPBKDF2)
}
