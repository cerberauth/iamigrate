package sapcdc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/bits"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
)

// The templates a salted digest's format can be.
const (
	saltFirst = "$salt$password"
	saltLast  = "$password$salt"
)

// keyAlgorithm is the params key naming the CDC algorithm of a password that
// can't be carried over.
const keyAlgorithm = "sap_cdc_algorithm"

// hashSettings describes how a password was hashed.
type hashSettings struct {
	Algorithm    string `json:"algorithm"`
	Rounds       int    `json:"rounds,omitempty"`
	Salt         string `json:"salt,omitempty"`
	Format       string `json:"format,omitempty"`
	BinaryFormat string `json:"binaryFormat,omitempty"`
}

// accountPassword is an account's password field.
type accountPassword struct {
	Hash         string       `json:"hash"`
	HashSettings hashSettings `json:"hashSettings"`
}

// pbkdf2Digests is the digest behind each PBKDF2 algorithm. SAP doesn't
// document plain pbkdf2's; its 20 byte example hash is HMAC-SHA1's size.
var pbkdf2Digests = map[string]string{"pbkdf2": string(cmf.AlgSHA1), "pbkdf2_sha256": string(cmf.AlgSHA256), "pbkdf2_sha512": string(cmf.AlgSHA512)}

var digestAlgorithms = map[string]cmf.Algorithm{
	"md5": cmf.AlgMD5, "sha1": cmf.AlgSHA1, "sha256": cmf.AlgSHA256, "sha512": cmf.AlgSHA512,
}

// The most CDC takes on import.
const (
	maxHashBytes = 64  // 512 bits
	maxSaltBytes = 128 // 1024 bits
)

const bcryptAlphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

var bcryptBase64 = base64.NewEncoding(bcryptAlphabet).WithPadding(base64.NoPadding)

// toCMF converts a CDC password, keeping one CMF can't carry as not portable.
func toCMF(p accountPassword) *cmf.Password {
	s := p.HashSettings
	algorithm := strings.ToLower(s.Algorithm)
	plain := s.BinaryFormat == ""
	hashed, herr := iamhash.DecodeBytes(p.Hash, cmf.EncodingBase64)
	salt, serr := iamhash.DecodeBytes(s.Salt, cmf.EncodingBase64)

	switch {
	case algorithm == "bcrypt":
		if mcf, ok := bcryptString(p, hashed, salt); ok {
			if out, err := iamhash.Normalize(mcf, iamhash.Hint{}); err == nil {
				return &out
			}
		}
	case pbkdf2Digests[algorithm] != "":
		if plain && s.Format == "" && herr == nil && serr == nil && len(hashed) > 0 && len(salt) > 0 && s.Rounds > 0 {
			digest := pbkdf2Digests[algorithm]
			return &cmf.Password{
				Algorithm: cmf.AlgPBKDF2,
				Hash:      cmf.HashValue{Value: base64.StdEncoding.EncodeToString(hashed), Encoding: cmf.EncodingBase64, Digest: digest},
				Salt:      &cmf.SaltValue{Value: base64.StdEncoding.EncodeToString(salt), Encoding: cmf.EncodingBase64, Position: cmf.SaltPrefix},
				Params:    map[string]any{"digest": digest, "iterations": s.Rounds, "keylen": len(hashed)},
				Portable:  true,
			}
		}
	case digestAlgorithms[algorithm] != "":
		// Without a format, CDC's default puts the salt after the password.
		position, known := cmf.SaltSuffix, true
		switch s.Format {
		case "", saltLast:
		case saltFirst:
			position = cmf.SaltPrefix
		default:
			known = false
		}
		if plain && known && s.Rounds <= 1 && herr == nil && serr == nil && len(hashed) > 0 {
			out := &cmf.Password{
				Algorithm: digestAlgorithms[algorithm],
				Hash:      cmf.HashValue{Value: base64.StdEncoding.EncodeToString(hashed), Encoding: cmf.EncodingBase64},
				Portable:  true,
			}
			if len(salt) > 0 {
				out.Salt = &cmf.SaltValue{Value: base64.StdEncoding.EncodeToString(salt), Encoding: cmf.EncodingBase64, Position: position}
			}
			return out
		}
	case strings.HasPrefix(p.Hash, "$argon2"):
		if out, err := iamhash.Normalize(p.Hash, iamhash.Hint{}); err == nil {
			return &out
		}
	}
	return notPortable(p)
}

// bcryptString is the modular crypt format of a bcrypt password: as CDC keeps
// it, or rebuilt from its parts.
func bcryptString(p accountPassword, hashed, salt []byte) (string, bool) {
	if strings.HasPrefix(p.Hash, "$2") {
		return p.Hash, true
	}
	if bytes.HasPrefix(hashed, []byte("$2")) {
		return string(hashed), true
	}
	rounds := p.HashSettings.Rounds
	if rounds < 16 || rounds&(rounds-1) != 0 || len(salt) != 16 || len(hashed) < 23 {
		return "", false
	}
	return fmt.Sprintf("$2a$%02d$%s%s", bits.TrailingZeros(uint(rounds)),
		bcryptBase64.EncodeToString(salt), bcryptBase64.EncodeToString(hashed[:23])), true
}

// notPortable keeps what CDC says of a password no target can be given. CMF
// names the closest algorithm.
func notPortable(p accountPassword) *cmf.Password {
	name := strings.ToLower(p.HashSettings.Algorithm)
	algorithm := cmf.AlgSHA256
	for _, c := range []struct {
		prefix string
		alg    cmf.Algorithm
	}{
		{"bcrypt", cmf.AlgBcrypt}, {"pbkdf2", cmf.AlgPBKDF2}, {"md5", cmf.AlgMD5}, {"sha1", cmf.AlgSHA1},
		{"sha512", cmf.AlgSHA512}, {"drupal", cmf.AlgSHA512}, {"php_hmac", cmf.AlgHMAC},
	} {
		if strings.HasPrefix(name, c.prefix) {
			algorithm = c.alg
			break
		}
	}
	params := map[string]any{keyAlgorithm: p.HashSettings.Algorithm}
	if p.HashSettings.Format != "" {
		params["format"] = p.HashSettings.Format
	}
	return &cmf.Password{
		Algorithm: algorithm,
		Hash:      cmf.HashValue{Value: p.Hash, Encoding: cmf.EncodingBase64},
		Params:    params,
	}
}

// importPassword is the password parameter of accounts.importFullAccount.
type importPassword struct {
	HashedPassword         string        `json:"hashedPassword,omitempty"`
	HashSettings           *hashSettings `json:"hashSettings,omitempty"`
	CompoundHashedPassword string        `json:"compoundHashedPassword,omitempty"`
}

func intParam(params map[string]any, key string) int {
	switch v := params[key].(type) {
	case int:
		return v
	case float64:
		return int(v)
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

// fromCMF converts a portable CMF password into what CDC imports: bcrypt and
// Argon2 in their own format, the others as a base64 hash and its settings.
func fromCMF(p cmf.Password) (importPassword, error) {
	switch p.Algorithm {
	case cmf.AlgBcrypt:
		return importPassword{CompoundHashedPassword: p.Hash.Value}, nil
	case cmf.AlgArgon2:
		if p.PHCString == "" {
			return importPassword{}, fmt.Errorf("sap-cdc: argon2 needs a PHC string")
		}
		return importPassword{CompoundHashedPassword: p.PHCString}, nil
	}

	hashed, err := iamhash.DecodeBytes(p.Hash.Value, p.Hash.Encoding)
	if err != nil {
		return importPassword{}, fmt.Errorf("sap-cdc: hash: %w", err)
	}
	var salt []byte
	if p.Salt != nil {
		if salt, err = iamhash.DecodeBytes(p.Salt.Value, p.Salt.Encoding); err != nil {
			return importPassword{}, fmt.Errorf("sap-cdc: salt: %w", err)
		}
	}
	if len(hashed) > maxHashBytes {
		return importPassword{}, fmt.Errorf("sap-cdc: a hash of %d bits is over the 512 CDC takes", 8*len(hashed))
	}
	if len(salt) > maxSaltBytes {
		return importPassword{}, fmt.Errorf("sap-cdc: a salt of %d bits is over the 1024 CDC takes", 8*len(salt))
	}
	s := &hashSettings{Salt: base64.StdEncoding.EncodeToString(salt)}
	switch p.Algorithm {
	case cmf.AlgPBKDF2:
		digest, _ := p.Params["digest"].(string)
		if digest == "" {
			digest = p.Hash.Digest
		}
		for name, d := range pbkdf2Digests {
			if d == digest {
				s.Algorithm = name
			}
		}
		if s.Rounds = intParam(p.Params, "iterations"); s.Algorithm == "" || s.Rounds < 1 {
			return importPassword{}, fmt.Errorf("sap-cdc: pbkdf2 needs a sha1, sha256 or sha512 digest and its iterations")
		}
	case cmf.AlgMD5, cmf.AlgSHA1, cmf.AlgSHA256, cmf.AlgSHA512:
		s.Algorithm, s.Rounds = string(p.Algorithm), 1
		if len(salt) > 0 {
			s.Format = saltFirst
			if p.Salt.Position == cmf.SaltSuffix {
				s.Format = saltLast
			}
		}
	default:
		return importPassword{}, fmt.Errorf("sap-cdc: %s passwords can't be imported", p.Algorithm)
	}
	return importPassword{HashedPassword: base64.StdEncoding.EncodeToString(hashed), HashSettings: s}, nil
}
