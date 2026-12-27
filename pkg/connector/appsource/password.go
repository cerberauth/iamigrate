package appsource

import (
	"strings"
	"unicode"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
)

// modular reads a hash that describes itself (bcrypt, or a PHC string such
// as argon2's). Any other is kept as not portable, under the algorithm
// fallback names, so the user resets it. An empty value is no password.
func modular(v string, fallback cmf.Algorithm) *cmf.Password {
	if v == "" {
		return nil
	}
	if p, err := iamhash.Normalize(v, iamhash.Hint{}); err == nil && p.Algorithm != cmf.AlgLDAP {
		return &p
	}
	return nonPortable(fallback, v)
}

// looksHashed reports whether v, which no known format reads, may be a hash.
// Anything shorter than the shortest one, or with spaces, may be a password in
// clear, which is never exported.
func looksHashed(v string) bool {
	return len(v) >= 32 && !strings.ContainsFunc(v, unicode.IsSpace)
}

// nonPortable is a password no target can be given.
func nonPortable(alg cmf.Algorithm, v string) *cmf.Password {
	if v == "" {
		return nil
	}
	return &cmf.Password{Algorithm: alg, Hash: cmf.HashValue{Value: v, Encoding: cmf.EncodingUTF8}}
}

// digest reads a hex digest, the salt, if any, hashed at position around the
// password. One that isn't a digest of alg is kept as not portable.
func digest(alg cmf.Algorithm, v, salt string, position cmf.SaltPosition) *cmf.Password {
	p, err := iamhash.Normalize(v, iamhash.Hint{Algorithm: alg, Encoding: cmf.EncodingHex, Salt: []byte(salt), SaltPosition: position})
	if err != nil {
		return nonPortable(alg, v)
	}
	return &p
}
