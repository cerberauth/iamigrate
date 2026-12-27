package hash

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

var (
	// ldapWrappedRE matches a modular crypt format hash kept behind a scheme,
	// as OpenLDAP's {CRYPT} and {ARGON2} do.
	ldapWrappedRE = regexp.MustCompile(`(?i)^\{(?:CRYPT|ARGON2|BCRYPT)\}(\$(?:2[aby]|argon2id|argon2i)\$.+)$`)
	// ldapPBKDF2RE matches the PBKDF2 schemes of OpenLDAP and 389 Directory
	// Server: {PBKDF2[-<digest>]}<iterations>$<salt>$<hash>.
	ldapPBKDF2RE = regexp.MustCompile(`(?i)^\{PBKDF2(?:-(SHA1|SHA256|SHA512))?\}(\d+)\$([^$]+)\$([^$]+)$`)
	// ds389PBKDF2RE matches 389 Directory Server's older packed format.
	ds389PBKDF2RE = regexp.MustCompile(`(?i)^\{PBKDF2_SHA256\}(.+)$`)
)

// keyDigest is the digest's name in a PBKDF2 password's params and an HMAC's
// payload.
const keyDigest = "digest"

// The sizes of 389 Directory Server's {PBKDF2_SHA256} value: the iterations,
// then the salt, then the hash.
const (
	ds389IterationBytes = 4
	ds389SaltBytes      = 64
)

// decodeLDAPBase64 decodes standard base64, or the variant of it that writes
// "." for "+", padded or not.
func decodeLDAPBase64(s string) ([]byte, error) {
	return base64.RawStdEncoding.DecodeString(strings.ReplaceAll(strings.TrimRight(s, "="), ".", "+"))
}

func ldapPBKDF2(digest string, iterations int, salt, key []byte) cmf.Password {
	return cmf.Password{
		Algorithm: cmf.AlgPBKDF2,
		Hash:      cmf.HashValue{Value: b64raw(key), Encoding: cmf.EncodingBase64, Digest: digest},
		Salt:      &cmf.SaltValue{Value: b64raw(salt), Encoding: cmf.EncodingBase64, Position: cmf.SaltPrefix},
		Params:    map[string]any{keyDigest: digest, "iterations": iterations, "keylen": len(key)},
		Portable:  true,
	}
}

// normalizeLDAPPBKDF2 reads a {PBKDF2...}iterations$salt$hash value.
func normalizeLDAPPBKDF2(raw string) (cmf.Password, error) {
	m := ldapPBKDF2RE.FindStringSubmatch(raw)
	digest := strings.ToLower(m[1])
	if digest == "" {
		digest = digestSHA1
	}
	iterations, err := strconv.Atoi(m[2])
	salt, serr := decodeLDAPBase64(m[3])
	key, kerr := decodeLDAPBase64(m[4])
	if err != nil || serr != nil || kerr != nil || iterations < 1 || len(salt) == 0 || len(key) == 0 {
		return cmf.Password{}, fmt.Errorf("hash: malformed LDAP {PBKDF2} value")
	}
	return ldapPBKDF2(digest, iterations, salt, key), nil
}

// normalize389PBKDF2 reads 389 Directory Server's {PBKDF2_SHA256} value.
func normalize389PBKDF2(raw string) (cmf.Password, error) {
	b, err := decodeLDAPBase64(ds389PBKDF2RE.FindStringSubmatch(raw)[1])
	if err != nil || len(b) <= ds389IterationBytes+ds389SaltBytes {
		return cmf.Password{}, fmt.Errorf("hash: malformed 389 Directory Server {PBKDF2_SHA256} value")
	}
	iterations := int(binary.BigEndian.Uint32(b))
	return ldapPBKDF2(digestSHA256, iterations, b[ds389IterationBytes:ds389IterationBytes+ds389SaltBytes], b[ds389IterationBytes+ds389SaltBytes:]), nil
}
