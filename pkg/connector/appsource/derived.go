package appsource

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
)

// derived is a PBKDF2 or scrypt hash, its parts decoded.
type derived struct {
	digest    string
	salt, key []byte
	// rounds is PBKDF2's iterations; n, r and p are scrypt's parameters.
	rounds, n, r, p int
}

// readDerived decodes a PBKDF2 or scrypt password.
func readDerived(p cmf.Password) (derived, error) {
	// Firebase's scrypt is another algorithm.
	if p.Salt == nil || (p.Algorithm == cmf.AlgScrypt && p.Params["variant"] != nil) {
		return derived{}, fmt.Errorf("is not a standard %s hash with its salt", p.Algorithm)
	}
	key, err := iamhash.DecodeBytes(p.Hash.Value, p.Hash.Encoding)
	if err != nil {
		return derived{}, err
	}
	salt, err := iamhash.DecodeBytes(p.Salt.Value, p.Salt.Encoding)
	if err != nil {
		return derived{}, err
	}
	d := derived{digest: strings.ReplaceAll(strings.ToLower(p.Hash.Digest), "-", ""), salt: salt, key: key}
	needs := map[string]*int{"iterations": &d.rounds}
	if p.Algorithm == cmf.AlgScrypt {
		needs = map[string]*int{"cost": &d.n, "blockSize": &d.r, "parallelization": &d.p}
	}
	for name, into := range needs {
		switch v := p.Params[name].(type) {
		case int:
			*into = v
		case float64:
			*into = int(v)
		}
		if *into <= 0 || *into > math.MaxInt32 {
			return derived{}, fmt.Errorf("has no usable params.%s", name)
		}
	}
	return d, nil
}

// textSalt returns the salt as the text some applications keep it as.
func (d derived) textSalt() (string, error) {
	if len(d.salt) == 0 || !utf8.Valid(d.salt) || strings.ContainsAny(string(d.salt), "$\x00") {
		return "", errors.New("has a salt that isn't text, which the application can't store")
	}
	return string(d.salt), nil
}
