package sapcdc

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// A bcrypt password is read however the site keeps it, and still verifies.
func TestBcryptToCMF(t *testing.T) {
	mcf, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	require.NoError(t, err)
	parts := string(mcf[len("$2a$04$"):])
	salt, err := bcryptBase64.DecodeString(parts[:22])
	require.NoError(t, err)
	key, err := bcryptBase64.DecodeString(parts[22:])
	require.NoError(t, err)
	for name, p := range map[string]accountPassword{
		"as is":        {Hash: string(mcf)},
		"base64":       {Hash: b64(string(mcf))},
		"in its parts": {Hash: b64(string(key)), HashSettings: hashSettings{Rounds: 16, Salt: b64(string(salt))}},
	} {
		t.Run(name, func(t *testing.T) {
			p.HashSettings.Algorithm = "bcrypt"
			got := toCMF(p)
			require.True(t, got.Portable)
			ok, err := iamhash.Verify(*got, "pw")
			require.NoError(t, err)
			require.True(t, ok)
		})
	}
	require.False(t, toCMF(accountPassword{Hash: b64("short"), HashSettings: hashSettings{Algorithm: "bcrypt", Rounds: 10}}).Portable)
}

func TestDigestsToCMFAndBack(t *testing.T) {
	const argon = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"
	for name, c := range map[string]struct {
		in       accountPassword
		position cmf.SaltPosition
	}{
		"no format":   {accountPassword{b64("hash"), hashSettings{Algorithm: "sha256", Salt: b64("salt")}}, cmf.SaltSuffix},
		"salt last":   {accountPassword{b64("hash"), hashSettings{Algorithm: "SHA1", Rounds: 1, Salt: b64("salt"), Format: saltLast}}, cmf.SaltSuffix},
		"salt first":  {accountPassword{b64("hash"), hashSettings{Algorithm: "md5", Salt: b64("salt"), Format: saltFirst}}, cmf.SaltPrefix},
		"pbkdf2":      {accountPassword{b64("hash"), hashSettings{Algorithm: "pbkdf2", Rounds: 3000, Salt: b64("salt")}}, cmf.SaltPrefix},
		"pbkdf2 sha2": {accountPassword{b64("hash"), hashSettings{Algorithm: "pbkdf2_sha256", Rounds: 3000, Salt: b64("salt")}}, cmf.SaltPrefix},
	} {
		t.Run(name, func(t *testing.T) {
			p := toCMF(c.in)
			require.True(t, p.Portable)
			require.Equal(t, c.position, p.Salt.Position)
			back, err := fromCMF(*p)
			require.NoError(t, err)
			require.Equal(t, c.in.Hash, back.HashedPassword)
			require.Equal(t, strings.ToLower(c.in.HashSettings.Algorithm), back.HashSettings.Algorithm)
			require.Equal(t, c.in.HashSettings.Salt, back.HashSettings.Salt)
		})
	}
	unsalted := toCMF(accountPassword{b64("hash"), hashSettings{Algorithm: "sha512"}})
	require.True(t, unsalted.Portable)
	require.Nil(t, unsalted.Salt)

	p := toCMF(accountPassword{Hash: argon, HashSettings: hashSettings{Algorithm: "argon2"}})
	require.Equal(t, cmf.AlgArgon2, p.Algorithm)
	back, err := fromCMF(*p)
	require.NoError(t, err)
	require.Equal(t, argon, back.CompoundHashedPassword)
}

// What CMF can't describe is kept, with what the site says of it.
func TestNotPortable(t *testing.T) {
	for _, c := range []struct {
		settings hashSettings
		want     cmf.Algorithm
	}{
		{hashSettings{Algorithm: "sha256", Format: "wikipedia$salt$password"}, cmf.AlgSHA256},
		{hashSettings{Algorithm: "sha1", BinaryFormat: "x"}, cmf.AlgSHA1},
		{hashSettings{Algorithm: "md5", Rounds: 1000}, cmf.AlgMD5},
		{hashSettings{Algorithm: "md5_crypt"}, cmf.AlgMD5},
		{hashSettings{Algorithm: "pbkdf2_sha512"}, cmf.AlgPBKDF2},
		{hashSettings{Algorithm: "drupal"}, cmf.AlgSHA512},
		{hashSettings{Algorithm: "php_hmac_sha256"}, cmf.AlgHMAC},
		{hashSettings{Algorithm: "sap_abap"}, cmf.AlgSHA256},
	} {
		p := toCMF(accountPassword{b64("hash"), c.settings})
		require.False(t, p.Portable, c.settings.Algorithm)
		require.Equal(t, c.want, p.Algorithm)
		require.Equal(t, c.settings.Algorithm, p.Params[keyAlgorithm])
	}
}

func TestFromCMFRefuses(t *testing.T) {
	hash := func(n int) cmf.HashValue {
		return cmf.HashValue{Value: strings.Repeat("ab", n), Encoding: cmf.EncodingHex}
	}
	for name, c := range map[string]struct {
		p   cmf.Password
		err string
	}{
		"argon2 without a PHC string": {cmf.Password{Algorithm: cmf.AlgArgon2}, "PHC string"},
		"hash not hex":                {cmf.Password{Algorithm: cmf.AlgMD5, Hash: cmf.HashValue{Value: "zz", Encoding: cmf.EncodingHex}}, "hash:"},
		"salt not hex":                {cmf.Password{Algorithm: cmf.AlgMD5, Hash: hash(16), Salt: &cmf.SaltValue{Value: "zz", Encoding: cmf.EncodingHex}}, "salt:"},
		"long hash":                   {cmf.Password{Algorithm: cmf.AlgSHA512, Hash: hash(65)}, "over the 512"},
		"long salt":                   {cmf.Password{Algorithm: cmf.AlgSHA512, Hash: hash(64), Salt: &cmf.SaltValue{Value: strings.Repeat("a", 129), Encoding: cmf.EncodingUTF8}}, "over the 1024"},
		"pbkdf2 without iterations":   {cmf.Password{Algorithm: cmf.AlgPBKDF2, Hash: cmf.HashValue{Value: "ab", Encoding: cmf.EncodingHex, Digest: "sha256"}}, "iterations"},
		"another algorithm":           {cmf.Password{Algorithm: cmf.AlgMD4, Hash: hash(16)}, "can't be imported"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := fromCMF(c.p)
			require.ErrorContains(t, err, c.err)
		})
	}
}
