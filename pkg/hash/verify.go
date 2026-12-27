package hash

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // verifying legacy hashes users are migrating from
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // verifying legacy hashes users are migrating from
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	stdhash "hash"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/md4" //nolint:staticcheck,gosec // verifying legacy hashes users are migrating from
	"golang.org/x/crypto/scrypt"
)

// Digest names shared with the translators.
const (
	digestSHA256 = "sha256"
	digestSHA512 = "sha512"
)

// maxArgon2Memory, maxScryptCost and maxIterations bound what a stored hash's parameters can make
// a verification cost.
const (
	maxArgon2Memory = 1 << 21 // KiB, 2 GiB
	maxScryptCost   = 1 << 20
	maxIterations   = 10_000_000
)

// Verify reports whether password is the one p is the hash of. An error says
// p can't be verified at all, not that the password is wrong.
func Verify(p cmf.Password, password string) (bool, error) {
	if !p.Portable {
		return false, fmt.Errorf("hash: a non-portable password can't be verified")
	}
	switch p.Algorithm {
	case cmf.AlgBcrypt:
		err := bcrypt.CompareHashAndPassword([]byte(p.Hash.Value), []byte(password))
		if err == bcrypt.ErrMismatchedHashAndPassword || err == bcrypt.ErrPasswordTooLong {
			return false, nil
		}
		return err == nil, err
	case cmf.AlgArgon2:
		return verifyArgon2(p, password)
	case cmf.AlgScrypt:
		if p.Params["variant"] == firebaseVariant {
			return verifyFirebaseScrypt(p, password)
		}
		return verifyScrypt(p, password)
	case cmf.AlgPBKDF2:
		return verifyPBKDF2(p, password)
	case cmf.AlgMD4, cmf.AlgMD5, cmf.AlgSHA1, cmf.AlgSHA256, cmf.AlgSHA512:
		return verifyDigest(p, password)
	case cmf.AlgHMAC:
		return verifyHMAC(p, password)
	case cmf.AlgLDAP:
		return verifyLDAP(p.Hash.Value, password)
	}
	return false, fmt.Errorf("hash: unknown algorithm %q", p.Algorithm)
}

func equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// decodedHashAndSalt returns p's hash and salt bytes, the salt nil when p has
// none.
func decodedHashAndSalt(p cmf.Password) (key, salt []byte, err error) {
	if key, err = DecodeBytes(p.Hash.Value, p.Hash.Encoding); err != nil {
		return nil, nil, fmt.Errorf("hash: %s hash: %w", p.Algorithm, err)
	}
	if len(key) == 0 {
		return nil, nil, fmt.Errorf("hash: %s hash is empty", p.Algorithm)
	}
	if p.Salt != nil {
		if salt, err = DecodeBytes(p.Salt.Value, p.Salt.Encoding); err != nil {
			return nil, nil, fmt.Errorf("hash: %s salt: %w", p.Algorithm, err)
		}
	}
	return key, salt, nil
}

func verifyArgon2(p cmf.Password, password string) (bool, error) {
	m := argon2RE.FindStringSubmatch(p.PHCString)
	if m == nil {
		return false, fmt.Errorf("hash: argon2 needs a PHC string")
	}
	if m[2] != strconv.Itoa(argon2.Version) {
		return false, fmt.Errorf("hash: argon2 version %s isn't supported", m[2])
	}
	memory, _ := strconv.Atoi(m[3])
	iterations, _ := strconv.Atoi(m[4])
	threads, _ := strconv.Atoi(m[5])
	if memory < 1 || memory > maxArgon2Memory || iterations < 1 || iterations > maxIterations || threads < 1 || threads > 255 {
		return false, fmt.Errorf("hash: argon2 parameters out of range")
	}
	salt, err := DecodeBytes(m[6], cmf.EncodingBase64)
	if err != nil {
		return false, err
	}
	want, err := DecodeBytes(m[7], cmf.EncodingBase64)
	if err != nil || len(want) == 0 {
		return false, fmt.Errorf("hash: argon2 hash isn't valid base64")
	}
	derive := argon2.IDKey
	if m[1] == "argon2i" {
		derive = argon2.Key
	}
	got := derive([]byte(password), salt, uint32(iterations), uint32(memory), uint8(threads), uint32(len(want))) //nolint:gosec // bounded above
	return equal(got, want), nil
}

func verifyScrypt(p cmf.Password, password string) (bool, error) {
	want, salt, err := decodedHashAndSalt(p)
	if err != nil {
		return false, err
	}
	cost, _ := intParam(p.Params, "cost")
	blockSize, ok := intParam(p.Params, "blockSize")
	if !ok || blockSize == 0 {
		blockSize = 8
	}
	parallelization, ok := intParam(p.Params, "parallelization")
	if !ok || parallelization == 0 {
		parallelization = 1
	}
	if cost > maxScryptCost {
		return false, fmt.Errorf("hash: scrypt params.cost out of range")
	}
	got, err := scrypt.Key([]byte(password), salt, cost, blockSize, parallelization, len(want))
	if err != nil {
		return false, fmt.Errorf("hash: scrypt: %w", err)
	}
	return equal(got, want), nil
}

// verifyFirebaseScrypt checks Firebase's modified scrypt: the password's
// scrypt key encrypts the project's signer key with AES-CTR.
func verifyFirebaseScrypt(p cmf.Password, password string) (bool, error) {
	want, salt, err := decodedHashAndSalt(p)
	if err != nil {
		return false, err
	}
	params, err := firebaseScryptParams(p)
	if err != nil {
		return false, err
	}
	signer, err := decodeFirebaseBytes(params.SignerKey)
	if err != nil {
		return false, err
	}
	separator, err := decodeFirebaseBytes(params.SaltSeparator)
	if err != nil {
		return false, err
	}
	key, err := scrypt.Key([]byte(password), append(salt, separator...), 1<<params.MemoryCost, params.Rounds, 1, 32)
	if err != nil {
		return false, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return false, err
	}
	got := make([]byte, len(signer))
	cipher.NewCTR(block, make([]byte, aes.BlockSize)).XORKeyStream(got, signer) //nolint:gosec // Firebase defines its scrypt with a zero IV
	return equal(got, want), nil
}

// digestFunc returns the hash function named name.
func digestFunc(name string) (func() stdhash.Hash, error) {
	switch strings.ToLower(strings.ReplaceAll(name, "-", "")) {
	case "md4":
		return md4.New, nil
	case "md5":
		return md5.New, nil
	case "sha1":
		return sha1.New, nil
	case "sha224":
		return sha256.New224, nil
	case digestSHA256:
		return sha256.New, nil
	case "sha384":
		return sha512.New384, nil
	case digestSHA512:
		return sha512.New, nil
	}
	return nil, fmt.Errorf("hash: digest %q isn't supported", name)
}

func verifyPBKDF2(p cmf.Password, password string) (bool, error) {
	want, salt, err := decodedHashAndSalt(p)
	if err != nil {
		return false, err
	}
	digest, _ := p.Params["digest"].(string)
	if digest == "" {
		digest = p.Hash.Digest
	}
	newHash, err := digestFunc(digest)
	if err != nil {
		return false, err
	}
	iterations, _ := intParam(p.Params, "iterations")
	if iterations < 1 || iterations > maxIterations {
		return false, fmt.Errorf("hash: pbkdf2 params.iterations out of range")
	}
	got, err := pbkdf2.Key(newHash, password, salt, iterations, len(want))
	if err != nil {
		return false, fmt.Errorf("hash: pbkdf2: %w", err)
	}
	return equal(got, want), nil
}

// salted returns password with p's salt where its position says, a prefix by
// default.
func salted(p cmf.Password, password string, salt []byte) []byte {
	if p.Salt != nil && p.Salt.Position == cmf.SaltSuffix {
		return append([]byte(password), salt...)
	}
	return append(append([]byte{}, salt...), password...)
}

func verifyDigest(p cmf.Password, password string) (bool, error) {
	want, salt, err := decodedHashAndSalt(p)
	if err != nil {
		return false, err
	}
	newHash, err := digestFunc(string(p.Algorithm))
	if err != nil {
		return false, err
	}
	h := newHash()
	h.Write(salted(p, password, salt))
	return equal(h.Sum(nil), want), nil
}

func verifyHMAC(p cmf.Password, password string) (bool, error) {
	want, salt, err := decodedHashAndSalt(p)
	if err != nil {
		return false, err
	}
	newHash, err := digestFunc(p.Hash.Digest)
	if err != nil {
		return false, err
	}
	if p.Key == nil {
		return false, fmt.Errorf("hash: hmac needs a key")
	}
	key, err := DecodeBytes(p.Key.Value, p.Key.Encoding)
	if err != nil {
		return false, fmt.Errorf("hash: hmac key: %w", err)
	}
	mac := hmac.New(newHash, key)
	mac.Write(salted(p, password, salt))
	return equal(mac.Sum(nil), want), nil
}

// verifyLDAP checks an RFC 2307 userPassword: {SHA}, {SSHA256}, {MD5} and the
// like, the salted ones keeping their salt after the digest.
func verifyLDAP(value, password string) (bool, error) {
	m := ldapSchemeRE.FindStringSubmatch(value)
	if m == nil || !auth0LDAPScheme.MatchString(m[1]) {
		return false, fmt.Errorf("hash: LDAP scheme can't be verified")
	}
	scheme := strings.ToLower(m[1])
	salted := strings.HasPrefix(scheme, "smd5") || strings.HasPrefix(scheme, "ssha")
	name := scheme
	if salted {
		name = scheme[1:]
	}
	if name == "sha" {
		name = "sha1"
	}
	newHash, err := digestFunc(name)
	if err != nil {
		return false, err
	}
	raw, err := base64.StdEncoding.DecodeString(value[len(m[0]):])
	h := newHash()
	if err != nil || len(raw) < h.Size() || (!salted && len(raw) != h.Size()) {
		return false, fmt.Errorf("hash: LDAP value isn't a base64 {%s} digest", m[1])
	}
	h.Write([]byte(password))
	h.Write(raw[h.Size():])
	return equal(h.Sum(nil), raw[:h.Size()]), nil
}
