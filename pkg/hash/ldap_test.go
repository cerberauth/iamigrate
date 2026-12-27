package hash_test

import (
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // checking legacy hashes
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"hash"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
	"github.com/stretchr/testify/require"
)

// Values slappasswd (OpenLDAP 2.6) and pwdhash (389 Directory Server) printed
// for "secretpw".
func TestNormalizeLDAPPBKDF2(t *testing.T) {
	for name, c := range map[string]struct {
		raw        string
		digest     func() hash.Hash
		name       string
		iterations int
	}{
		"openldap sha256": {"{PBKDF2-SHA256}10000$3InZhd2nlMakRkJ77HwmQg$7yqpjl3sSQlZUuKI.3N2jZHKCYcjwPMYAbS.l8vOdWY", sha256.New, "sha256", 10000},
		"openldap sha512": {"{PBKDF2-SHA512}10000$J9nsk5X2xy.gPhYv37VF8w$dQegs1vL5O5z8udV936ACueM5KGYldzQHco4vMvX2yXPLM.in5CiKXEpxIke3CjrjhfbRGy0eaugJJ4dbnqqOQ", sha512.New, "sha512", 10000},
		"openldap sha1":   {"{PBKDF2}10000$6PSmHhOjm0mVK6n9Eum55g$WuGXlbHyuMs1UnwvTLBs7Ku0FFM", sha1.New, "sha1", 10000},
		"389 sha512":      {"{PBKDF2-SHA512}10000$VIvGYXI7IB4edCJmxZeVPM17sR9ya+en$xLFHb3ID3pi1vkJ0tPA0am1C0BiCW9p/xGOUdREiSzauQs18leLJefJYLEmVpey3DD4UhmRL1RVlTIXpx1fxCA==", sha512.New, "sha512", 10000},
		"389 packed":      {"{PBKDF2_SHA256}AAAgAAHvzPHiusOEqzuRNDWktb34//yV1V7NtPYAsi8EH6C8JGA1G9psD2tIAvSII5w6GhPN4k3edv0skyFsZWoRSQrNPpgX+lZAPMaTEF9Vq0chZUGLqmbZAgfg1L7lnmlUqQoJ8/pL5+xwHWm2Ob33D/SeppSouyXKxyebIs9lHPgZPE4UbI7dMVYidK+UTgzuTUgrEeM6flLRyXxhCMSiKRgXyjQn0/7WOoXdU2rLVxHmaNWTi2GSl4usefqwixsb86C7u0lVorZdabQU/jWZS54nvVL0f9Q7mxb/Cc92WTxkLdIUH3yxkKUZ4H4icHZ+I9BzT27YyjgFNGSUl7G580SiHS3yYpALTgnZxnYVNa8SlT1BLS7IRhiAa/HtTicN47KoeagmJOhnJmnMqd23j6QHjqJBmQkqrt6D2hM2ICsG", sha256.New, "sha256", 8192},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := iamhash.Normalize(c.raw, iamhash.Hint{})
			require.NoError(t, err)
			require.Equal(t, cmf.AlgPBKDF2, p.Algorithm)
			require.Equal(t, c.name, p.Params["digest"])
			require.Equal(t, c.iterations, p.Params["iterations"])
			salt, err := base64.RawStdEncoding.DecodeString(p.Salt.Value)
			require.NoError(t, err)
			want, err := base64.RawStdEncoding.DecodeString(p.Hash.Value)
			require.NoError(t, err)
			got, err := pbkdf2.Key(c.digest, "secretpw", salt, c.iterations, len(want))
			require.NoError(t, err)
			require.Equal(t, want, got)
		})
	}
}

func TestNormalizeLDAPSchemes(t *testing.T) {
	for _, raw := range []string{
		"{SSHA512}hNjIkxSP3Heq/iAef4mn1mVL85L50sEkBWQ6I1b9OwRmxtrSQHYI6vu4nHPNZQSWd8FAx+TqJs+O1tfyA1Di+sE/2b4yRQ08",
		"{SHA256}0/LbiQn0LsjymfNbCHy3V8UnutjnrOtNDp7sTo1SkGg=",
		"{ssha}cWX5vzHniQShH/LvBi0czNm4sPpY1kV6",
	} {
		p, err := iamhash.Normalize(raw, iamhash.Hint{})
		require.NoError(t, err, raw)
		require.Equal(t, cmf.AlgLDAP, p.Algorithm)
		require.Equal(t, raw, p.Hash.Value)
	}

	p, err := iamhash.Normalize("{ARGON2}$argon2i$v=19$m=4096,t=3,p=1$P+Ujiydp+m6qH2LsbhkAoQ$MJeHsg30wbufCHGoOJuY7qNYRfx+rNn+PlLy7LZwdwI", iamhash.Hint{})
	require.NoError(t, err)
	require.Equal(t, cmf.AlgArgon2, p.Algorithm)

	p, err = iamhash.Normalize("{CRYPT}$2b$10$jSTQjfDV/IlpY/Ix05MjZu48Y8D0QpllULBdx0U40N/VqKqjN91dW", iamhash.Hint{})
	require.NoError(t, err)
	require.Equal(t, cmf.AlgBcrypt, p.Algorithm)

	for _, bad := range []string{"{PBKDF2}x$y$z", "{PBKDF2_SHA256}AAAA", "{CRYPT}$6$salt$hash"} {
		_, err := iamhash.Normalize(bad, iamhash.Hint{})
		require.Error(t, err, bad)
	}
}
