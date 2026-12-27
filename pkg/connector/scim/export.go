package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/progress"
)

// What the provider's groups become.
const (
	GroupsAsOrganizations = "organizations"
	GroupsAsRoles         = "roles"
	GroupsAsNone          = "none"
)

// keyExternalID is the app_metadata key holding a user's externalId.
const keyExternalID = "external_id"

// ExportOptions configures an export from a SCIM provider.
type ExportOptions struct {
	connector.BaseExportOptions
	// GroupsAs says what groups become (GroupsAs*). Required.
	GroupsAs string
}

// mappedAttributes are the attributes of a user resource that have a place
// of their own, or none worth keeping.
var mappedAttributes = []string{
	"schemas", "id", "externalId", "userName", "name", "displayName", "nickName", "profileUrl",
	"locale", "preferredLanguage", "emails", "phoneNumbers", "photos", "active", "password",
	"groups", "meta", schemaEnterprise,
}

func contacts(values []value) []cmf.Contact {
	var out []cmf.Contact
	for _, v := range values {
		if v.Value == "" || slices.ContainsFunc(out, func(c cmf.Contact) bool { return strings.EqualFold(c.Value, v.Value) }) {
			continue
		}
		// SCIM doesn't say whether an address was verified.
		c := cmf.Contact{Value: v.Value, Primary: v.Primary}
		if v.Primary {
			out = append([]cmf.Contact{c}, out...)
			continue
		}
		out = append(out, c)
	}
	if len(out) > 0 {
		out[0].Primary = true
		for i := 1; i < len(out); i++ {
			out[i].Primary = false
		}
	}
	return out
}

// userFromResource translates a user resource into CMF. Core and enterprise
// attributes with no CMF field, and any other extension's, are kept in
// app_metadata.
func userFromResource(raw json.RawMessage) (cmf.User, error) {
	var r user
	var all map[string]any
	if err := json.Unmarshal(raw, &r); err != nil {
		return cmf.User{}, fmt.Errorf("scim: decoding a user: %w", err)
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		return cmf.User{}, fmt.Errorf("scim: decoding a user: %w", err)
	}
	u := cmf.User{
		CMFVersion: cmf.Version,
		SourceID:   r.ID,
		Username:   r.UserName,
		Emails:     contacts(r.Emails),
		Phones:     contacts(r.PhoneNumbers),
		Profile:    cmf.Profile{Name: r.DisplayName, Nickname: r.NickName, Locale: r.Locale},
		Blocked:    r.Active != nil && !*r.Active,
		Provenance: cmf.Provenance{SourceConnector: Name, ExportedAt: time.Now().UTC()},
	}
	if u.Profile.Locale == "" {
		u.Profile.Locale = r.PreferredLanguage
	}
	if n := r.Name; n != nil {
		u.Profile.GivenName, u.Profile.FamilyName = n.GivenName, n.FamilyName
		if u.Profile.Name == "" {
			u.Profile.Name = n.Formatted
		}
	}
	if photos := contacts(r.Photos); len(photos) > 0 {
		u.Profile.Picture = photos[0].Value
	}
	// A userName that is the email, or the only address, is the email.
	if strings.Contains(r.UserName, "@") {
		if len(u.Emails) == 0 {
			u.Emails = []cmf.Contact{{Value: r.UserName, Primary: true}}
		}
		if strings.EqualFold(r.UserName, u.Emails[0].Value) {
			u.Username = ""
		}
	}

	metadata := map[string]any{}
	for k, v := range all {
		if !slices.Contains(mappedAttributes, k) && v != nil {
			metadata[k] = v
		}
	}
	for k, v := range r.Enterprise {
		metadata[k] = v
	}
	if r.ExternalID != "" {
		metadata[keyExternalID] = r.ExternalID
	}
	if len(metadata) > 0 {
		u.AppMetadata = metadata
	}
	return u, nil
}

// readGroups reads the provider's groups as organizations or roles, and the
// IDs of the groups of each user.
func readGroups(ctx context.Context, client *Client, as string, manifest *connector.Manifest) (*connector.Directory, map[string][]string, error) {
	dir := &connector.Directory{}
	members := map[string][]string{}
	err := client.list(ctx, "/Groups", "", func(page []json.RawMessage) error {
		for _, raw := range page {
			var g group
			if err := json.Unmarshal(raw, &g); err != nil {
				return fmt.Errorf("scim: decoding a group: %w", err)
			}
			if as == GroupsAsRoles {
				dir.Roles = append(dir.Roles, cmf.Role{SourceID: g.ID, Name: g.DisplayName})
			} else {
				dir.Organizations = append(dir.Organizations, cmf.Organization{SourceID: g.ID, Name: g.DisplayName, DisplayName: g.DisplayName})
			}
			for _, m := range g.Members {
				if strings.EqualFold(m.Type, "Group") {
					manifest.SkippedRecords = append(manifest.SkippedRecords, connector.SkippedRecord{
						SourceID: m.Value, Reason: fmt.Sprintf("nested group of %s: its members aren't added to it", g.DisplayName),
					})
					continue
				}
				// A provider may list a member twice.
				if !slices.Contains(members[m.Value], g.ID) {
					members[m.Value] = append(members[m.Value], g.ID)
				}
			}
		}
		return nil
	})
	return dir, members, err
}

// Export streams every user of the provider into w. SCIM never returns
// passwords, so users are exported without one.
func (c *Connector) Export(ctx context.Context, w *cmf.Writer, eo connector.ExportOptions) (connector.Manifest, error) {
	c.dir = nil
	manifest := connector.Manifest{}
	opts, ok := eo.(ExportOptions)
	if !ok {
		return manifest, fmt.Errorf("scim: Export requires scim.ExportOptions, got %T", eo)
	}
	var members map[string][]string
	switch opts.GroupsAs {
	case GroupsAsOrganizations, GroupsAsRoles:
		dir, m, err := readGroups(ctx, c.Client, opts.GroupsAs, &manifest)
		if err != nil {
			return manifest, fmt.Errorf("scim: listing groups: %w", err)
		}
		c.dir, members = dir, m
	case GroupsAsNone:
	default:
		return manifest, errors.New("scim: say what groups become: organizations, roles or none")
	}

	bar := progress.FromContext(ctx)
	err := c.Client.list(ctx, "/Users", "", func(page []json.RawMessage) error {
		for _, raw := range page {
			bar.Add(1)
			u, err := userFromResource(raw)
			if err != nil {
				return err
			}
			if u.SourceID == "" || (u.Username == "" && len(u.Emails) == 0 && len(u.Phones) == 0) {
				manifest.SkippedRecords = append(manifest.SkippedRecords, connector.SkippedRecord{SourceID: u.SourceID, Reason: "no id or identifier"})
				continue
			}
			for _, id := range members[u.SourceID] {
				if opts.GroupsAs == GroupsAsRoles {
					u.GlobalRoles = append(u.GlobalRoles, id)
				} else {
					u.Memberships = append(u.Memberships, cmf.Membership{Organization: id})
				}
			}
			if err := w.WriteUser(u); err != nil {
				return fmt.Errorf("scim: writing user %s: %w", u.SourceID, err)
			}
			manifest.RecordCount++
		}
		return nil
	})
	if err != nil {
		return manifest, fmt.Errorf("scim: listing users: %w", err)
	}
	return manifest, nil
}
