package azureb2c

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/progress"
)

// Name is the connector's identifier, as used for --source.
const Name = "azure-ad-b2c"

// pageSize is the number of users requested per page; Graph caps $top at 999
// for users.
const pageSize = 999

// Sign-in types of a user's identities.
const (
	signInEmail     = "emailAddress"
	signInUsername  = "userName"
	signInFederated = "federated"
)

var (
	// emailSignIn matches emailAddress and the emailAddress1.. a tenant with
	// several sign-in emails per user has.
	emailSignIn = regexp.MustCompile(`^emailAddress\d*$`)
	// phoneSignIn matches the phone sign-in types.
	phoneSignIn = regexp.MustCompile(`^(?i:phone|phoneNumber|mobilePhone)\d*$`)
)

// extensionAttribute matches the Graph name of a B2C custom attribute:
// extension_<b2c-extensions-app client ID without hyphens>_<name>.
var extensionAttribute = regexp.MustCompile(`^extension_[0-9a-fA-F]{32}_(\w+)$`)

// ValidateExtensionAttributes reports an error for any name that isn't the
// Graph name of a B2C custom attribute.
func ValidateExtensionAttributes(names []string) error {
	for _, n := range names {
		if !extensionAttribute.MatchString(n) {
			return fmt.Errorf("azure-ad-b2c: %q is not a custom attribute name (expected extension_<app ID without hyphens>_<name>)", n)
		}
	}
	return nil
}

// ExportOptions configures reading users out of a B2C tenant as a source.
type ExportOptions struct {
	connector.BaseExportOptions
	// ExtensionAttributes are the custom attributes to export, by their Graph
	// name (extension_<app ID>_<name>). Graph returns none of them unless
	// asked. Each lands in user_metadata under its own name, without the
	// extension_<app ID>_ prefix.
	ExtensionAttributes []string
	// Filter is an OData $filter expression limiting the exported users,
	// e.g. "creationType eq 'LocalAccount'". Empty means every user.
	Filter string
	// Limit caps the number of exported users, to try an export on a sample.
	// Zero means no cap.
	Limit int
	// Mapping's identities say what the tenant's custom sign-in types are.
	Mapping mapping.Mapping
}

// signInKind is what a local sign-in type signs in with, empty for one that
// is neither standard nor in the mapping's identities.
func signInKind(signInType string, m mapping.Mapping) cmf.Identifier {
	switch {
	case emailSignIn.MatchString(signInType):
		return cmf.IdentifierEmail
	case signInType == signInUsername:
		return cmf.IdentifierUsername
	case phoneSignIn.MatchString(signInType):
		return cmf.IdentifierPhone
	}
	return cmf.Identifier(m.Identities[signInType])
}

// validateIdentities reports a mapping giving a sign-in type a kind CMF
// doesn't have.
func validateIdentities(m mapping.Mapping) error {
	for signInType, kind := range m.Identities {
		switch cmf.Identifier(kind) {
		case cmf.IdentifierEmail, cmf.IdentifierUsername, cmf.IdentifierPhone:
		default:
			return fmt.Errorf("azure-ad-b2c: identities.%s: %q is not email, username, or phone", signInType, kind)
		}
	}
	return nil
}

// Connector is the Azure AD B2C SourceConnector.
type Connector struct {
	Client *Client
}

// New returns an Azure AD B2C connector using client.
func New(client *Client) *Connector {
	return &Connector{Client: client}
}

func (*Connector) Name() string { return Name }

// graphUser is the part of a Graph user resource an export reads.
type graphUser struct {
	ID                string     `json:"id"`
	AccountEnabled    *bool      `json:"accountEnabled"`
	DisplayName       string     `json:"displayName"`
	GivenName         string     `json:"givenName"`
	Surname           string     `json:"surname"`
	Mail              string     `json:"mail"`
	OtherMails        []string   `json:"otherMails"`
	MobilePhone       string     `json:"mobilePhone"`
	PreferredLanguage string     `json:"preferredLanguage"`
	Identities        []identity `json:"identities"`
}

// identity is one way a user signs in: with a local email address or user
// name (issuer is the tenant), or through a federated identity provider.
type identity struct {
	SignInType       string `json:"signInType"`
	Issuer           string `json:"issuer"`
	IssuerAssignedID string `json:"issuerAssignedId"`
}

// selectFields are the user properties the export asks for; Graph returns
// only a few of them by default.
var selectFields = []string{
	"id", "accountEnabled", "displayName", "givenName", "surname",
	"mail", "otherMails", "mobilePhone", "preferredLanguage", "identities",
}

// usersURL builds the first page's request URL.
func (c *Client) usersURL(opts ExportOptions) string {
	top := pageSize
	if opts.Limit > 0 && opts.Limit < top {
		top = opts.Limit
	}
	q := url.Values{
		"$select": {strings.Join(append(append([]string{}, selectFields...), opts.ExtensionAttributes...), ",")},
		"$top":    {strconv.Itoa(top)},
	}
	if opts.Filter != "" {
		q.Set("$filter", opts.Filter)
	}
	// Graph reads a "+" as a literal plus, not a space.
	return strings.TrimSuffix(c.BaseURL, "/") + "/users?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}

// userFromGraph translates one Graph user into CMF. Graph never returns a
// password hash, so Password is always nil. The second result is why the
// user can't be exported, empty if it can.
func userFromGraph(g graphUser, raw map[string]any, opts ExportOptions, sourceConnector string) (cmf.User, []connector.DroppedIdentifier, string) {
	u := cmf.User{
		CMFVersion: cmf.Version,
		SourceID:   g.ID,
		Profile: cmf.Profile{
			GivenName:  g.GivenName,
			FamilyName: g.Surname,
			Name:       g.DisplayName,
			Locale:     g.PreferredLanguage,
		},
		Blocked:    g.AccountEnabled != nil && !*g.AccountEnabled,
		Provenance: cmf.Provenance{SourceConnector: sourceConnector, ExportedAt: time.Now().UTC()},
	}

	// Graph doesn't say whether an address was verified, so none is marked
	// so: the target asks the user to confirm it rather than trusting it.
	seen := map[string]bool{}
	addEmail := func(v string) {
		key := strings.ToLower(v)
		if v == "" || seen[key] {
			return
		}
		seen[key] = true
		u.Emails = append(u.Emails, cmf.Contact{Value: v, Primary: len(u.Emails) == 0})
	}
	seenPhones := map[string]bool{}
	addPhone := func(v string) {
		if v == "" || seenPhones[v] {
			return
		}
		seenPhones[v] = true
		u.Phones = append(u.Phones, cmf.Contact{Value: v, Primary: len(u.Phones) == 0})
	}
	var dropped []connector.DroppedIdentifier
	for _, id := range g.Identities {
		if id.SignInType == signInFederated {
			if id.Issuer == "" || id.IssuerAssignedID == "" {
				dropped = append(dropped, connector.DroppedIdentifier{SourceID: g.ID, Kind: signInFederated, Value: id.Issuer + id.IssuerAssignedID})
				continue
			}
			u.LinkedIdentities = append(u.LinkedIdentities, cmf.LinkedIdentity{
				Kind: cmf.LinkFederated, Provider: id.Issuer, Subject: id.IssuerAssignedID,
			})
			continue
		}
		if id.IssuerAssignedID == "" {
			continue
		}
		switch signInKind(id.SignInType, opts.Mapping) {
		case cmf.IdentifierEmail:
			addEmail(id.IssuerAssignedID)
		case cmf.IdentifierPhone:
			addPhone(id.IssuerAssignedID)
		case cmf.IdentifierUsername:
			switch {
			case u.Username == "":
				u.Username = id.IssuerAssignedID
			case u.Username != id.IssuerAssignedID:
				// CMF has one username: a further one signs in to the same
				// account, so it is a local identity of it.
				u.LinkedIdentities = append(u.LinkedIdentities, cmf.LinkedIdentity{
					Kind: cmf.LinkLocal, Username: id.IssuerAssignedID,
				})
			}
		default:
			dropped = append(dropped, connector.DroppedIdentifier{SourceID: g.ID, Kind: id.SignInType, Value: id.IssuerAssignedID})
		}
	}
	// Contact addresses come after the ones the user signs in with.
	addEmail(g.Mail)
	for _, m := range g.OtherMails {
		addEmail(m)
	}
	addPhone(g.MobilePhone)

	for _, name := range opts.ExtensionAttributes {
		v, ok := raw[name]
		if !ok || v == nil {
			continue
		}
		if u.UserMetadata == nil {
			u.UserMetadata = map[string]any{}
		}
		u.UserMetadata[extensionAttribute.FindStringSubmatch(name)[1]] = v
	}

	if len(u.Emails) == 0 && u.Username == "" && len(u.Phones) == 0 {
		return u, dropped, "no email, username, or phone number"
	}
	return u, dropped, ""
}

// Export streams every user of the B2C tenant into w as CMF users,
// following Graph's page links. Users are exported without a password,
// since Graph doesn't return password hashes.
func (c *Connector) Export(ctx context.Context, w *cmf.Writer, eo connector.ExportOptions) (connector.Manifest, error) {
	manifest := connector.Manifest{}
	opts, ok := eo.(ExportOptions)
	if !ok {
		return manifest, fmt.Errorf("azure-ad-b2c: Export requires azureb2c.ExportOptions, got %T", eo)
	}
	if err := ValidateExtensionAttributes(opts.ExtensionAttributes); err != nil {
		return manifest, err
	}
	if opts.Limit < 0 {
		return manifest, fmt.Errorf("azure-ad-b2c: export limit must not be negative")
	}
	if err := validateIdentities(opts.Mapping); err != nil {
		return manifest, err
	}
	bar := progress.FromContext(ctx)

	seen := 0
	next := c.Client.usersURL(opts)
	for next != "" {
		if !c.Client.sameHost(next) {
			return manifest, fmt.Errorf("azure-ad-b2c: refusing to follow page link to another host: %s", next)
		}
		var page struct {
			Value    []json.RawMessage `json:"value"`
			NextLink string            `json:"@odata.nextLink"`
		}
		if err := c.Client.getJSON(ctx, next, &page); err != nil {
			return manifest, fmt.Errorf("azure-ad-b2c: listing users: %w", err)
		}

		for _, rawUser := range page.Value {
			if opts.Limit > 0 && seen >= opts.Limit {
				break
			}
			seen++
			bar.Add(1)

			var g graphUser
			if err := json.Unmarshal(rawUser, &g); err != nil {
				return manifest, fmt.Errorf("azure-ad-b2c: decoding user: %w", err)
			}
			var attrs map[string]any
			if len(opts.ExtensionAttributes) > 0 {
				if err := json.Unmarshal(rawUser, &attrs); err != nil {
					return manifest, fmt.Errorf("azure-ad-b2c: decoding user %s: %w", g.ID, err)
				}
			}
			u, dropped, skipReason := userFromGraph(g, attrs, opts, Name)
			manifest.DroppedIdentifiers = append(manifest.DroppedIdentifiers, dropped...)
			if g.ID == "" {
				skipReason = "no id"
			}
			if skipReason != "" {
				manifest.SkippedRecords = append(manifest.SkippedRecords, connector.SkippedRecord{SourceID: g.ID, Reason: skipReason})
				continue
			}
			if err := w.WriteUser(u); err != nil {
				return manifest, fmt.Errorf("azure-ad-b2c: writing user %s: %w", u.SourceID, err)
			}
			manifest.RecordCount++
		}
		next = page.NextLink
		if opts.Limit > 0 && seen >= opts.Limit {
			break
		}
	}
	return manifest, nil
}
