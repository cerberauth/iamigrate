package sapcdc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/progress"
)

// pageSize is how many accounts one accounts.search page holds.
const pageSize = 500

// accountFields are the fields the search selects, the password included.
const accountFields = "UID, isActive, isRegistered, isVerified, created, lastLogin, loginIDs, emails, phoneNumber, " +
	"profile, data, preferences, password, identities, socialProviders"

// ExportOptions configures an export from a site.
type ExportOptions struct {
	connector.BaseExportOptions
	// Query is a WHERE clause narrowing the accounts exported, without the
	// keyword. Lite accounts are only looked for without one.
	Query string
	// Limit caps the number of users exported, zero for no cap.
	Limit int
	// CountTFA asks each exported account's enrolled second factors, one call
	// per account, to count them as non-portable.
	CountTFA bool
}

// account is an accounts.search or accounts.getAccountInfo account.
type account struct {
	UID          string `json:"UID"`
	IsActive     *bool  `json:"isActive"`
	IsRegistered *bool  `json:"isRegistered"`
	Created      string `json:"created"`
	LastLogin    string `json:"lastLogin"`
	PhoneNumber  string `json:"phoneNumber"`
	LoginIDs     struct {
		Username         string   `json:"username"`
		Emails           []string `json:"emails"`
		UnverifiedEmails []string `json:"unverifiedEmails"`
	} `json:"loginIDs"`
	Emails struct {
		Verified   []string `json:"verified"`
		Unverified []string `json:"unverified"`
	} `json:"emails"`
	Profile     map[string]any   `json:"profile"`
	Data        map[string]any   `json:"data"`
	Preferences map[string]any   `json:"preferences"`
	Password    *accountPassword `json:"password"`
	Identities  []struct {
		Provider string `json:"provider"`
	} `json:"identities"`
}

// The profile attributes with a CMF field.
var mappedProfile = []string{"firstName", "lastName", "name", "nickname", "photoURL", "locale", "username", "email"}

// The app_metadata keys holding what CMF has no field for.
const (
	keyPreferences = "preferences"
	keyCreated     = "created"
	keyLastLogin   = "last_login"
)

// socialProvider reports a sign-in identity of a social or federated
// provider, not the site's own.
func socialProvider(name string) bool { return name != "" && name != "site" }

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// emails merges an account's addresses, the sign-in ones first.
func emails(a account) []cmf.Contact {
	verified := map[string]bool{}
	for _, e := range a.Emails.Verified {
		verified[strings.ToLower(e)] = true
	}
	var out []cmf.Contact
	for _, list := range [][]string{a.LoginIDs.Emails, a.LoginIDs.UnverifiedEmails, {str(a.Profile, "email")}, a.Emails.Verified, a.Emails.Unverified} {
		for _, e := range list {
			if e == "" || slices.ContainsFunc(out, func(c cmf.Contact) bool { return strings.EqualFold(c.Value, e) }) {
				continue
			}
			out = append(out, cmf.Contact{Value: e, Verified: verified[strings.ToLower(e)], Primary: len(out) == 0})
		}
	}
	return out
}

func userFromAccount(a account) cmf.User {
	u := cmf.User{
		CMFVersion: cmf.Version,
		SourceID:   a.UID,
		Username:   a.LoginIDs.Username,
		Emails:     emails(a),
		Profile: cmf.Profile{
			GivenName: str(a.Profile, "firstName"), FamilyName: str(a.Profile, "lastName"), Name: str(a.Profile, "name"),
			Nickname: str(a.Profile, "nickname"), Picture: str(a.Profile, "photoURL"), Locale: str(a.Profile, "locale"),
		},
		Blocked:    a.IsActive != nil && !*a.IsActive,
		Provenance: cmf.Provenance{SourceConnector: Name, ExportedAt: time.Now().UTC()},
	}
	if u.Username == "" {
		u.Username = str(a.Profile, "username")
	}
	if u.Profile.Name == "" {
		u.Profile.Name = strings.TrimSpace(u.Profile.GivenName + " " + u.Profile.FamilyName)
	}
	if a.PhoneNumber != "" {
		u.Phones = []cmf.Contact{{Value: a.PhoneNumber, Verified: true, Primary: true}}
	}
	if a.Password != nil && a.Password.Hash != "" {
		u.Password = toCMF(*a.Password)
	}

	app := map[string]any{}
	for k, v := range a.Data {
		app[k] = v
	}
	if len(a.Preferences) > 0 {
		app[keyPreferences] = a.Preferences
	}
	if a.Created != "" {
		app[keyCreated] = a.Created
	}
	if a.LastLogin != "" {
		app[keyLastLogin] = a.LastLogin
	}
	if len(app) > 0 {
		u.AppMetadata = app
	}
	for k, v := range a.Profile {
		if slices.Contains(mappedProfile, k) {
			continue
		}
		if u.UserMetadata == nil {
			u.UserMetadata = map[string]any{}
		}
		u.UserMetadata[k] = v
	}
	return u
}

// search pages through the accounts query selects with a cursor. A failed
// page is retried with the same cursor, which stays valid a few minutes.
func (c *Client) search(ctx context.Context, query string, page func([]json.RawMessage) (more bool, err error)) error {
	params := url.Values{"query": {query}, "openCursor": {"true"}}
	for {
		var out struct {
			Results      []json.RawMessage `json:"results"`
			NextCursorID string            `json:"nextCursorId"`
		}
		if err := c.call(ctx, "accounts.search", params, &out); err != nil {
			return err
		}
		more, err := page(out.Results)
		if err != nil || !more || out.NextCursorID == "" {
			return err
		}
		params = url.Values{"cursorId": {out.NextCursorID}}
	}
}

// tfaTypes are the CDC second factor providers.
var tfaTypes = map[string]cmf.MFAType{
	"gigyaTotp": cmf.MFATOTP, "gigyaPhone": cmf.MFASMS, "gigyaEmail": cmf.MFAEmail, "gigyaPush": cmf.MFAPush,
}

// secondFactors returns the account's enrolled second factors, none of which
// can be moved.
func (c *Client) secondFactors(ctx context.Context, uid string) ([]cmf.MFAFactor, error) {
	var out struct {
		ActiveProviders []struct {
			Name string `json:"name"`
		} `json:"activeProviders"`
	}
	if err := c.call(ctx, "accounts.tfa.getProviders", url.Values{keyUID: {uid}}, &out); err != nil {
		return nil, err
	}
	var factors []cmf.MFAFactor
	for _, p := range out.ActiveProviders {
		if t, ok := tfaTypes[p.Name]; ok {
			factors = append(factors, cmf.MFAFactor{Type: t})
		}
	}
	return factors, nil
}

// Export streams the site's registered accounts into w.
func (c *Connector) Export(ctx context.Context, w *cmf.Writer, eo connector.ExportOptions) (connector.Manifest, error) {
	manifest := connector.Manifest{
		HashAlgorithmCounts:  map[cmf.Algorithm]int{},
		NonPortableMFACounts: map[cmf.MFAType]int{},
	}
	opts, ok := eo.(ExportOptions)
	if !ok {
		return manifest, fmt.Errorf("sap-cdc: Export requires sapcdc.ExportOptions, got %T", eo)
	}
	if opts.Limit < 0 {
		return manifest, fmt.Errorf("sap-cdc: export limit must not be negative")
	}
	query := "SELECT " + accountFields + " FROM accounts"
	if opts.Query != "" {
		query += " WHERE " + opts.Query
	}
	size := pageSize
	if opts.Limit > 0 {
		size = min(size, opts.Limit)
	}
	query += fmt.Sprintf(" LIMIT %d", size)

	bar := progress.FromContext(ctx)
	skip := func(uid, reason string) {
		manifest.SkippedRecords = append(manifest.SkippedRecords, connector.SkippedRecord{SourceID: uid, Reason: reason})
	}
	err := c.Client.search(ctx, query, func(results []json.RawMessage) (bool, error) {
		for _, raw := range results {
			if opts.Limit > 0 && manifest.RecordCount >= opts.Limit {
				return false, nil
			}
			bar.Add(1)
			var a account
			if err := json.Unmarshal(raw, &a); err != nil {
				return false, fmt.Errorf("sap-cdc: decoding an account: %w", err)
			}
			if a.IsRegistered != nil && !*a.IsRegistered {
				skip(a.UID, "registration not completed")
				continue
			}
			u := userFromAccount(a)
			if u.SourceID == "" || (u.Username == "" && len(u.Emails) == 0 && len(u.Phones) == 0 && len(a.Identities) == 0) {
				skip(a.UID, "no UID or identifier")
				continue
			}
			if opts.CountTFA {
				factors, err := c.Client.secondFactors(ctx, a.UID)
				if err != nil {
					return false, fmt.Errorf("sap-cdc: reading the second factors of %s: %w", a.UID, err)
				}
				u.MFAFactors = factors
			}
			if err := w.WriteUser(u); err != nil {
				return false, fmt.Errorf("sap-cdc: writing user %s: %w", u.SourceID, err)
			}
			manifest.RecordCount++
			if u.Password == nil {
				manifest.RequiresPasswordReset = append(manifest.RequiresPasswordReset, u.SourceID)
			} else {
				manifest.HashAlgorithmCounts[u.Password.Algorithm]++
				if !u.Password.Portable {
					manifest.RequiresPasswordReset = append(manifest.RequiresPasswordReset, u.SourceID)
				}
			}
			for _, f := range u.MFAFactors {
				manifest.NonPortableMFACounts[f.Type]++
			}
			for _, i := range a.Identities {
				if socialProvider(i.Provider) {
					manifest.NonPortableIdentities++
				}
			}
		}
		return opts.Limit == 0 || manifest.RecordCount < opts.Limit, nil
	})
	if err != nil {
		return manifest, fmt.Errorf("sap-cdc: searching accounts: %w", err)
	}

	// Lite accounts, an email with no sign-in, are kept apart.
	if opts.Query == "" && opts.Limit == 0 {
		err = c.Client.search(ctx, fmt.Sprintf("SELECT UID FROM emailAccounts LIMIT %d", pageSize), func(results []json.RawMessage) (bool, error) {
			for _, raw := range results {
				var a account
				if err := json.Unmarshal(raw, &a); err != nil {
					return false, fmt.Errorf("sap-cdc: decoding a lite account: %w", err)
				}
				skip(a.UID, "lite account (emailAccounts): no sign-in to migrate")
			}
			return true, nil
		})
		if err != nil {
			return manifest, fmt.Errorf("sap-cdc: searching lite accounts: %w", err)
		}
	}
	return manifest, nil
}
