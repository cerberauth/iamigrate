package connector

import "github.com/cerberauth/iamigrate/pkg/cmf"

// LazyMode is how a target can have a password checked at its user's first
// sign-in, by the verifier.
type LazyMode string

const (
	// LazyOnImport is a target whose login hook is called for a user imported
	// without a password (Kratos' password migration hook).
	LazyOnImport LazyMode = "on_import"
	// LazyOnSignIn is a target whose login hook is only called for a user it
	// doesn't have, which it then creates (Auth0's custom database, Cognito's
	// user migration trigger).
	LazyOnSignIn LazyMode = "on_sign_in"
)

// MigratesCode is the ImportReport.Skipped code of a user not imported
// because the target creates them at their first sign-in.
const MigratesCode = "MIGRATES_AT_SIGN_IN"

// VerifierEntry is one account of the verifier table: the identifiers it
// signs in with, the hashes any of which its password may match, and the
// profile a target creating it at sign-in needs.
type VerifierEntry struct {
	SourceID    string          `json:"source_id"`
	TargetID    string          `json:"target_id,omitempty"`
	Identifiers []string        `json:"identifiers"`
	Passwords   []cmf.Password  `json:"passwords"`
	Profile     VerifierProfile `json:"profile"`
}

// VerifierProfile is what a target creating a user at sign-in is told of them.
type VerifierProfile struct {
	Email         string         `json:"email,omitempty"`
	EmailVerified bool           `json:"email_verified,omitempty"`
	Username      string         `json:"username,omitempty"`
	Phone         string         `json:"phone_number,omitempty"`
	PhoneVerified bool           `json:"phone_verified,omitempty"`
	GivenName     string         `json:"given_name,omitempty"`
	FamilyName    string         `json:"family_name,omitempty"`
	Name          string         `json:"name,omitempty"`
	Blocked       bool           `json:"blocked,omitempty"`
	AppMetadata   map[string]any `json:"app_metadata,omitempty"`
	UserMetadata  map[string]any `json:"user_metadata,omitempty"`
}
