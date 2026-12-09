package stdformat_test

import (
	"testing"

	. "github.com/cerberauth/iamigrate/pkg/stdformat"
	"github.com/stretchr/testify/assert"
)

func TestIsEmailAddress(t *testing.T) {
	for s, want := range map[string]bool{
		"ann@example.com":        true,
		"o'neil@example.com":     true,
		"a@b":                    true,
		"Ann <ann@example.com>":  false,
		"ann@example.com (Ann)":  false,
		"ann":                    false,
		"ann@@example.com":       false,
		"":                       false,
		" ann@example.com":       false,
		"ann.@example.com":       false,
		"\"a b\"@example.com":    false, // net/mail unquotes the local part
		"ann@[192.0.2.1]":        true,
		"ann@example.com, b@c.d": false,
	} {
		assert.Equal(t, want, IsEmailAddress(s), "%q", s)
	}
}

func TestIsE164(t *testing.T) {
	for s, want := range map[string]bool{
		"+14155550123":      true,
		"+33612345678":      true,
		"+390612345678":     true, // Italian leading zero is part of the number
		"+10005550100":      true, // well-formed, even if unassigned
		"14155550123":       false,
		"+1 415 555 0123":   false,
		"+1-415-555-0123":   false,
		"+0123456789":       false,
		"+999123456789":     false, // no such country calling code
		"+1234567890123456": false, // over 15 digits
		"+":                 false,
		"":                  false,
	} {
		assert.Equal(t, want, IsE164(s), "%q", s)
	}
}

func TestIsValidPhone(t *testing.T) {
	for s, want := range map[string]bool{
		"+33612345678":      true,
		"+33 6 12 34 56 78": true,
		"+12025550143":      true,
		"+1-202-555-0143":   true,
		"+10005550100":      false, // no US area code starts with 0
		"+999123456789":     false,
		"0612345678":        false, // no country calling code
		"":                  false,
	} {
		assert.Equal(t, want, IsValidPhone(s), "%q", s)
	}
}

func TestIsUnpaddedBase32(t *testing.T) {
	for s, want := range map[string]bool{
		"JBSWY3DPEHPK3PXP":           true,
		"JBSWY3DP":                   true,
		"jbswy3dpehpk3pxp":           false, // RFC 4648 Base32 is uppercase
		"JBSWY3DPEB======":           false, // padded
		"JBSWY3D1":                   false, // 1 isn't in the alphabet
		"JBSWY3DP EHPK":              false,
		"A":                          false, // no whole byte
		"JBSWY3DPEHPK3PXPJBSWY3DPEH": true,  // 16 bytes
		"JBSWY3DPEHPK3PXPJBSWY3DPE":  false,
		"":                           false,
	} {
		assert.Equal(t, want, IsUnpaddedBase32(s), "%q", s)
	}
}
