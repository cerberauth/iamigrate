package fixture

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/storage"
)

// AnswerKeyEntry pairs one generated user's source_id with their login
// identifiers and the cleartext credentials used to produce their CMF
// record. Only the identifiers the user was generated with are set.
type AnswerKeyEntry struct {
	SourceID   string `json:"source_id"`
	Email      string `json:"email,omitempty"`
	Username   string `json:"username,omitempty"`
	Phone      string `json:"phone,omitempty"`
	Password   string `json:"password,omitempty"`
	TOTPSecret string `json:"totp_secret,omitempty"`
	// Linked are the user's linked identities, the local ones with their own
	// cleartext password.
	Linked []AnswerKeyLinked `json:"linked,omitempty"`
}

// AnswerKeyLinked is one linked identity of a generated user.
type AnswerKeyLinked struct {
	Kind     cmf.LinkKind `json:"kind"`
	SourceID string       `json:"source_id,omitempty"`
	Email    string       `json:"email,omitempty"`
	Password string       `json:"password,omitempty"`
	Provider string       `json:"provider,omitempty"`
	Subject  string       `json:"subject,omitempty"`
}

// LoginIdentifier returns the identifier to log in with: the email if the
// user has one, else the username, else the phone.
func (e AnswerKeyEntry) LoginIdentifier() string {
	switch {
	case e.Email != "":
		return e.Email
	case e.Username != "":
		return e.Username
	default:
		return e.Phone
	}
}

// AnswerKey is the answer-key.json shape: never merged into
// users.cmf.jsonl, gitignored by default, and the only thing that lets the
// live integration test log in as a fixture user.
type AnswerKey struct {
	Entries []AnswerKeyEntry `json:"entries"`
}

// WriteAnswerKey writes k as JSON to path.
func WriteAnswerKey(ctx context.Context, path string, k AnswerKey) error {
	b, err := json.MarshalIndent(k, "", "  ")
	if err != nil {
		return fmt.Errorf("fixture: encoding answer-key.json: %w", err)
	}
	if err := storage.WriteFileAs(ctx, path, b, storage.RoleAnswerKey); err != nil {
		return fmt.Errorf("fixture: writing %s: %w", path, err)
	}
	return nil
}
