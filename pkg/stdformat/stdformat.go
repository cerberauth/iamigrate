// Package stdformat checks values against the published standards the
// targets' field rules refer to (RFC 5322 email addresses, ITU-T E.164
// phone numbers, RFC 4648 Base32), using the standard library or a
// maintained implementation of the standard instead of hand-written
// patterns.
package stdformat

import (
	"encoding/base32"
	"net/mail"

	"github.com/nyaruka/phonenumbers/v2"
)

// IsEmailAddress reports whether s is a bare RFC 5322 addr-spec, such as
// "ann@example.com", and not one with a display name or comments, such as
// "Ann <ann@example.com>".
func IsEmailAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

// maxE164Digits is the most digits ITU-T E.164 allows in a number,
// country calling code included.
const maxE164Digits = 15

// IsE164 reports whether s is a phone number written in ITU-T E.164 form:
// a "+", an assigned country calling code, then the national number, with
// no spaces or punctuation and at most 15 digits in all. It doesn't check
// that the number exists in its country's numbering plan; see IsValidPhone.
func IsE164(s string) bool {
	if len(s) > 1+maxE164Digits {
		return false
	}
	n, err := phonenumbers.Parse(s, "")
	return err == nil && phonenumbers.Format(n, phonenumbers.E164) == s
}

// IsValidPhone reports whether s, in international form with a leading "+",
// is a number that exists in its country's numbering plan, as Google's
// libphonenumber metadata describes it. Spaces and punctuation are allowed,
// as they are in the JSON Schema "tel" format Ory Kratos checks traits
// against.
func IsValidPhone(s string) bool {
	n, err := phonenumbers.Parse(s, "")
	return err == nil && phonenumbers.IsValidNumber(n)
}

// unpaddedBase32 is RFC 4648 section 6 Base32, without "=" padding.
var unpaddedBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// IsUnpaddedBase32 reports whether s is a non-empty RFC 4648 Base32 string
// in its uppercase alphabet, without "=" padding, as TOTP secrets (RFC 6238)
// are usually exchanged. A length no whole number of bytes encodes to, such
// as a single character, is rejected.
func IsUnpaddedBase32(s string) bool {
	if s == "" {
		return false
	}
	b, err := unpaddedBase32.DecodeString(s)
	return err == nil && unpaddedBase32.EncodedLen(len(b)) == len(s)
}
