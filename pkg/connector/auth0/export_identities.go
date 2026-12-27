package auth0

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
)

// keyIdentities is the profile attribute listing the accounts linked into a
// user.
const keyIdentities = "identities"

// queryFields is the query parameter naming the fields an endpoint returns.
const queryFields = "fields"

// Identity providers that aren't social or enterprise ones: a database
// connection, and the passwordless ones.
const (
	providerDatabase = "auth0"
	providerSMS      = "sms"
	providerEmail    = "email"
)

// exportIdentity is one of a user's identities, the first their own and the
// others linked into it.
type exportIdentity struct {
	Connection string `json:"connection"`
	Provider   string `json:"provider"`
	// UserID is a number for some providers.
	UserID any `json:"user_id"`
	// ProfileData is the linked account's own profile.
	ProfileData *struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Username      string `json:"username"`
		PhoneNumber   string `json:"phone_number"`
		PhoneVerified bool   `json:"phone_verified"`
	} `json:"profileData"`
}

func (i exportIdentity) subject() string {
	switch v := i.UserID.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprint(i.UserID)
}

func (i exportIdentity) federated() bool {
	return i.Provider != providerDatabase && i.Provider != providerSMS && i.Provider != providerEmail
}

// incomplete reports whether identities lacks what a linked database or
// passwordless account signs in with.
func incomplete(identities []exportIdentity) bool {
	for i, id := range identities {
		if i > 0 && !id.federated() && id.ProfileData == nil {
			return true
		}
	}
	return false
}

// fetchIdentities reads a user's identities from the Management API, for a
// job result that doesn't have them whole. A user deleted since the job ran
// has none.
func fetchIdentities(ctx context.Context, client *Client, limiter *rateLimiter, userID string) ([]exportIdentity, error) {
	if err := limiter.wait(ctx); err != nil {
		return nil, err
	}
	var out struct {
		Identities []exportIdentity `json:"identities"`
	}
	path := "/users/" + url.PathEscape(userID) + "?" + url.Values{queryFields: {keyIdentities}, "include_fields": {"true"}}.Encode()
	err := retryTransient(ctx, isTransient, func() error {
		var raw json.RawMessage
		rl, err := client.doJSON(ctx, http.MethodGet, path, nil, &raw)
		limiter.observe(rl)
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, &out)
	})
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("auth0: reading the identities of %s: %w", userID, err)
	}
	return out.Identities, nil
}

// linkedIdentities maps a user's identities: every social or enterprise one,
// and every database or passwordless one linked into the first, which is the
// user themselves. A linked account nothing says how to sign in to is
// returned as dropped.
func linkedIdentities(userID string, identities []exportIdentity) (linked []cmf.LinkedIdentity, dropped []connector.DroppedIdentifier) {
	for i, id := range identities {
		subject := id.subject()
		if id.federated() {
			provider := id.Connection
			if provider == "" {
				provider = id.Provider
			}
			if provider != "" && subject != "" {
				linked = append(linked, cmf.LinkedIdentity{Kind: cmf.LinkFederated, Provider: provider, Subject: subject})
			}
			continue
		}
		if i == 0 {
			continue
		}
		sourceID := id.Provider + "|" + strings.TrimPrefix(subject, id.Provider+"|")
		l := cmf.LinkedIdentity{Kind: cmf.LinkLocal, SourceID: sourceID}
		if p := id.ProfileData; p != nil {
			l.Username = p.Username
			if p.Email != "" {
				l.Emails = []cmf.Contact{{Value: p.Email, Verified: p.EmailVerified, Primary: true}}
			}
			if p.PhoneNumber != "" {
				l.Phones = []cmf.Contact{{Value: p.PhoneNumber, Verified: p.PhoneVerified, Primary: true}}
			}
		}
		if l.Username == "" && len(l.Emails) == 0 && len(l.Phones) == 0 {
			dropped = append(dropped, connector.DroppedIdentifier{SourceID: userID, Kind: string(cmf.LinkLocal), Value: sourceID})
			continue
		}
		linked = append(linked, l)
	}
	return linked, dropped
}
