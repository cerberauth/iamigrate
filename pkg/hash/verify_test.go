package hash_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/fixture"
	"github.com/cerberauth/iamigrate/pkg/hash"
	"github.com/stretchr/testify/require"
)

func TestVerify(t *testing.T) {
	const password = "correct horse battery staple"
	for name, spec := range map[string]fixture.HashSpec{
		"bcrypt": {Algorithm: cmf.AlgBcrypt, Params: map[string]string{"cost": "4"}},
		"scrypt": {Algorithm: cmf.AlgScrypt, Params: map[string]string{"cost": "16"}},
		"pbkdf2": {Algorithm: cmf.AlgPBKDF2, Params: map[string]string{"iterations": "10", "digest": "sha512"}},
		"argon2": {Algorithm: cmf.AlgArgon2, Params: map[string]string{"memory": "1024", "time": "1"}},
		"md4":    {Algorithm: cmf.AlgMD4},
		"md5":    {Algorithm: cmf.AlgMD5},
		"sha1":   {Algorithm: cmf.AlgSHA1},
		"sha256": {Algorithm: cmf.AlgSHA256},
		"sha512": {Algorithm: cmf.AlgSHA512},
		"hmac":   {Algorithm: cmf.AlgHMAC},
		"ldap":   {Algorithm: cmf.AlgLDAP},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := fixture.HashPassword(spec, password)
			require.NoError(t, err)
			ok, err := hash.Verify(p, password)
			require.NoError(t, err)
			require.True(t, ok)
			ok, err = hash.Verify(p, "wrong")
			require.NoError(t, err)
			require.False(t, ok)
		})
	}
}

func TestVerifyFirebaseScrypt(t *testing.T) {
	v := firebaseVector
	p, err := hash.NormalizeFirebaseScrypt(v.hash, v.salt, v.cfg)
	require.NoError(t, err)
	ok, err := hash.Verify(p, v.password)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = hash.Verify(p, "wrong")
	require.NoError(t, err)
	require.False(t, ok)
}

func TestVerifySaltPosition(t *testing.T) {
	// sha256("password" + "salt")
	p := cmf.Password{
		Algorithm: cmf.AlgSHA256, Portable: true,
		Hash: cmf.HashValue{Value: "7a37b85c8918eac19a9089c0fa5a2ab4dce3f90528dcdeec108b23ddf3607b99", Encoding: cmf.EncodingHex},
		Salt: &cmf.SaltValue{Value: "salt", Encoding: cmf.EncodingUTF8, Position: cmf.SaltSuffix},
	}
	ok, err := hash.Verify(p, "password")
	require.NoError(t, err)
	require.True(t, ok)
}

func TestVerifyRefusesWhatItCantCheck(t *testing.T) {
	for _, p := range []cmf.Password{
		{Algorithm: cmf.AlgBcrypt},
		{Algorithm: "crypt", Portable: true},
		{Algorithm: cmf.AlgArgon2, Portable: true},
		{Algorithm: cmf.AlgLDAP, Portable: true, Hash: cmf.HashValue{Value: "{CRYPT}x"}},
		{Algorithm: cmf.AlgSHA1, Portable: true},
		{Algorithm: cmf.AlgPBKDF2, Portable: true, Hash: cmf.HashValue{Value: "ab", Encoding: cmf.EncodingHex}},
	} {
		_, err := hash.Verify(p, "x")
		require.Error(t, err, "%+v", p)
	}
}
