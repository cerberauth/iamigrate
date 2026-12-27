// Package scim implements the SCIM 2.0 (RFC 7643, RFC 7644) source and
// target connector: users and groups read from, or created through, a
// provider's /Users and /Groups.
package scim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/progress"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
)

// Name is the connector's identifier, as used for --source/--target.
const Name = "scim"

// UserExistsCode is the ImportError code of a user the provider already has.
const UserExistsCode = "USER_EXISTS"

const (
	requestErrorCode = "REQUEST_ERROR"
	groupErrorCode   = "GROUP_ERROR"
)

// memberChunk is how many members are added to a group at a time.
const memberChunk = 100

// Connector is the SCIM SourceConnector and TargetConnector.
type Connector struct {
	Client *Client
	// dir is the groups the last Export read.
	dir *connector.Directory
}

// New returns a SCIM connector using client.
func New(client *Client) *Connector { return &Connector{Client: client} }

func (*Connector) Name() string { return Name }

// Directory returns the organizations or roles the last Export made of the
// groups, nil when it left them aside.
func (c *Connector) Directory() *connector.Directory { return c.dir }

// Capabilities declares no password hash algorithm and no MFA factor: SCIM
// takes neither. Organizations and roles both become groups.
func (*Connector) Capabilities() connector.Capabilities {
	return connector.Capabilities{
		SupportsOrgs:       true,
		SupportsRoles:      true,
		SupportsUpsert:     true,
		PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierEmail, cmf.IdentifierUsername, cmf.IdentifierPhone},
		// A user resource holds them all: which ones sign in is up to the
		// provider.
		LoginIdentifiers: map[cmf.Identifier]int{cmf.IdentifierEmail: connector.AnyNumber, cmf.IdentifierUsername: 1, cmf.IdentifierPhone: connector.AnyNumber},
	}
}

// ValidateUser checks u has something to be its userName.
func (*Connector) ValidateUser(u cmf.User) []connector.Problem {
	if userName(u) == "" {
		return []connector.Problem{{SourceID: u.SourceID, Field: "username", Rule: "SCIM needs a userName: a username, email or phone number"}}
	}
	return nil
}

// IsConflict reports a user the provider already has.
func (*Connector) IsConflict(e connector.ImportError) bool { return e.Code == UserExistsCode }

// userName is the identifier u is created under: the one identity.primary
// picked, else the username, email or phone number.
func userName(u cmf.User) string {
	email, phone := "", ""
	if len(u.Emails) > 0 {
		email = u.Emails[0].Value
	}
	if len(u.Phones) > 0 {
		phone = u.Phones[0].Value
	}
	switch {
	case u.Login == cmf.IdentifierEmail && email != "":
		return email
	case u.Login == cmf.IdentifierPhone && phone != "":
		return phone
	case u.Username != "":
		return u.Username
	case email != "":
		return email
	}
	return phone
}

func values(cs []cmf.Contact) []value {
	out := make([]value, len(cs))
	for i, c := range cs {
		out[i] = value{Value: c.Value, Primary: i == 0}
	}
	return out
}

// enterpriseAttributes are those of the enterprise extension (RFC 7643
// §4.3), taken from app_metadata.
var enterpriseAttributes = []string{"employeeNumber", "costCenter", "organization", "division", "department", "manager"}

// buildUser translates a CMF user into a user resource. externalId is the
// source ID, and the password, which SCIM providers would take in clear only,
// is left out.
func buildUser(u cmf.User) (user, error) {
	login := userName(u)
	if login == "" {
		return user{}, errors.New("scim: the user has no username, email or phone number to be its userName")
	}
	active := !u.Blocked
	r := user{
		Schemas: []string{schemaUser}, ExternalID: u.SourceID, UserName: login,
		DisplayName: u.Profile.Name, NickName: u.Profile.Nickname, Locale: u.Profile.Locale,
		Emails: values(u.Emails), PhoneNumbers: values(u.Phones), Active: &active,
	}
	if u.Profile.GivenName != "" || u.Profile.FamilyName != "" {
		r.Name = &name{GivenName: u.Profile.GivenName, FamilyName: u.Profile.FamilyName}
	}
	if u.Profile.Picture != "" {
		r.Photos = []value{{Value: u.Profile.Picture, Type: "photo"}}
	}
	for _, k := range enterpriseAttributes {
		if v, ok := u.AppMetadata[k]; ok {
			if r.Enterprise == nil {
				r.Enterprise = map[string]any{}
				r.Schemas = append(r.Schemas, schemaEnterprise)
			}
			r.Enterprise[k] = v
		}
	}
	return r, nil
}

// CheckTargetField refuses every target field: user resources are built from
// CMF's own.
func (*Connector) CheckTargetField(path string) error {
	return importprep.ErrNotSettable(Name, path, "not supported")
}

// Import creates the users, then the groups of the organizations and roles,
// with their members.
func (c *Connector) Import(ctx context.Context, r *cmf.Reader, m mapping.Mapping, opts connector.ImportOptions) (connector.ImportReport, error) {
	applier, err := importprep.New(m, c.CheckTargetField, hooks.FromContext(ctx), importprep.WithPrimaryIdentifiers(c.Capabilities().PrimaryIdentifiers), importprep.WithTarget(Name), importprep.WithCapabilities(c.Capabilities()))
	if err != nil {
		return connector.ImportReport{}, err
	}
	tr := importprep.NewReader(ctx, r, applier)
	var report connector.ImportReport
	bar := progress.FromContext(ctx)
	// The users of each organization and role, by source ID.
	orgMembers, roleMembers := map[string][]string{}, map[string][]string{}

	for {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		batch, err := tr.ReadBatch()
		if err == io.EOF {
			break
		}
		if err != nil {
			return report, err
		}

		var sources []string
		var users []cmf.User
		var bodies []any
		for _, p := range batch {
			bar.Add(1)
			body, err := buildUser(p.User)
			if err != nil {
				report.Failed = append(report.Failed, connector.ImportError{SourceID: p.User.SourceID, Code: "TRANSLATION_ERROR", Message: err.Error()})
				continue
			}
			sources, users, bodies = append(sources, p.User.SourceID), append(users, p.User), append(bodies, body)
		}
		if bodies, err = applier.Payloads(ctx, sources, bodies); err != nil {
			return report, err
		}

		for i, source := range sources {
			id, updated, err := c.createUser(ctx, bodies[i], opts.Upsert)
			if err != nil {
				if ctx.Err() != nil {
					return report, ctx.Err()
				}
				code := requestErrorCode
				if status(err) == http.StatusConflict {
					code = UserExistsCode
				}
				report.Failed = append(report.Failed, connector.ImportError{SourceID: source, Code: code, Message: err.Error()})
				continue
			}
			report.Succeeded = append(report.Succeeded, source)
			report.SetTargetID(source, id)
			if updated {
				report.Upserted = append(report.Upserted, source)
			}
			u := users[i]
			// SCIM has no attribute for a social or enterprise login.
			_, pending := connector.FederatedLinks(u, nil)
			report.PendingLinks = append(report.PendingLinks, pending...)
			if u.Password != nil {
				report.RequiresPasswordReset = append(report.RequiresPasswordReset, source)
			}
			if len(u.MFAFactors) > 0 {
				report.RequiresReenrollment = append(report.RequiresReenrollment, source)
			}
			for _, membership := range u.Memberships {
				orgMembers[membership.Organization] = append(orgMembers[membership.Organization], id)
				for _, role := range membership.Roles {
					roleMembers[role] = append(roleMembers[role], id)
				}
			}
			for _, role := range u.GlobalRoles {
				roleMembers[role] = append(roleMembers[role], id)
			}
		}
	}
	tr.Report(&report)
	tr.ReportLogins(&report)

	report.OrgIDMap, report.RoleIDMap = map[string]string{}, map[string]string{}
	for _, o := range opts.Organizations {
		display := o.DisplayName
		if display == "" {
			display = o.Name
		}
		c.createGroup(ctx, "organization:"+o.SourceID, o.SourceID, display, orgMembers[o.SourceID], report.OrgIDMap, &report)
	}
	for _, role := range opts.Roles {
		c.createGroup(ctx, "role:"+role.SourceID, role.SourceID, role.Name, roleMembers[role.SourceID], report.RoleIDMap, &report)
	}
	return report, ctx.Err()
}

// createUser creates the user body describes, or with upsert replaces the one
// with its userName. It returns the provider's ID for it.
func (c *Connector) createUser(ctx context.Context, body any, upsert bool) (string, bool, error) {
	var created user
	err := c.Client.do(ctx, http.MethodPost, "/Users", body, &created)
	if err == nil {
		return created.ID, false, nil
	}
	if !upsert || status(err) != http.StatusConflict {
		return "", false, err
	}
	// A hook may have replaced the payload: read back what was sent.
	raw, merr := json.Marshal(body)
	if merr != nil {
		return "", false, merr
	}
	var sent user
	if err := json.Unmarshal(raw, &sent); err != nil {
		return "", false, err
	}
	existing, found, err := c.find(ctx, sent.UserName)
	if err != nil || !found {
		return "", false, errors.Join(err, errors.New("scim: the user in conflict couldn't be found by its userName"))
	}
	if err := c.Client.do(ctx, http.MethodPut, "/Users/"+url.PathEscape(existing.ID), body, nil); err != nil {
		return "", false, err
	}
	return existing.ID, true, nil
}

// find returns the user with userName, which the answer is checked to have: a
// provider may ignore a filter it doesn't support and list everyone. userName
// is case-insensitive (RFC 7643 §4.1.1).
func (c *Connector) find(ctx context.Context, userName string) (user, bool, error) {
	var found user
	ok := false
	err := c.Client.list(ctx, "/Users", filterEquals("userName", userName), func(page []json.RawMessage) error {
		for _, raw := range page {
			var u user
			if err := json.Unmarshal(raw, &u); err != nil {
				return fmt.Errorf("scim: decoding a user: %w", err)
			}
			if !ok && strings.EqualFold(u.UserName, userName) {
				found, ok = u, true
			}
		}
		return nil
	})
	return found, ok, err
}

// createGroup creates the group of an organization or a role, or reuses the
// one an earlier import made, and adds members to it. externalID tells the two
// apart. A failure is reported under source, and doesn't stop the others.
func (c *Connector) createGroup(ctx context.Context, externalID, source, displayName string, members []string, ids map[string]string, report *connector.ImportReport) {
	fail := func(err error) {
		report.Failed = append(report.Failed, connector.ImportError{SourceID: source, Code: groupErrorCode, Message: err.Error()})
	}
	var g group
	err := c.Client.list(ctx, "/Groups", filterEquals("externalId", externalID), func(page []json.RawMessage) error {
		// As in find, the filter may have been ignored.
		for _, raw := range page {
			var candidate group
			if err := json.Unmarshal(raw, &candidate); err != nil {
				return fmt.Errorf("scim: decoding a group: %w", err)
			}
			if g.ID == "" && candidate.ExternalID == externalID {
				g = candidate
			}
		}
		return nil
	})
	if err != nil {
		fail(err)
		return
	}
	if g.ID == "" {
		body := group{Schemas: []string{schemaGroup}, ExternalID: externalID, DisplayName: displayName}
		if err := c.Client.do(ctx, http.MethodPost, "/Groups", body, &g); err != nil {
			fail(err)
			return
		}
	}
	ids[source] = g.ID
	// Those an earlier import added, or with the role in two organizations,
	// are added once: not every provider ignores an add of a member it has.
	has := map[string]bool{}
	for _, m := range g.Members {
		has[m.Value] = true
	}
	members = slices.DeleteFunc(members, func(id string) bool {
		seen := has[id]
		has[id] = true
		return seen
	})
	for len(members) > 0 {
		n := min(memberChunk, len(members))
		add := make([]member, n)
		for i, id := range members[:n] {
			add[i] = member{Value: id}
		}
		body := patch{Schemas: []string{schemaPatch}, Operations: []patchOperation{{Op: "add", Path: "members", Value: add}}}
		if err := c.Client.do(ctx, http.MethodPatch, "/Groups/"+url.PathEscape(g.ID), body, nil); err != nil {
			fail(fmt.Errorf("adding members: %w", err))
			return
		}
		members = members[n:]
	}
}

// Verify looks every user up, by the ID the import gave them or by their
// userName, and compares whether they are active and their email.
func (c *Connector) Verify(ctx context.Context, r *cmf.Reader) (connector.DiffReport, error) {
	return reconcile.Run(ctx, r, c.check)
}

func (c *Connector) check(ctx context.Context, u cmf.User, l reconcile.Lookup) (reconcile.Found, error) {
	var found user
	if l.TargetID != "" {
		err := c.Client.do(ctx, http.MethodGet, "/Users/"+url.PathEscape(l.TargetID), nil, &found)
		if status(err) == http.StatusNotFound {
			return reconcile.Found{Missing: true}, nil
		}
		if err != nil {
			return reconcile.Found{}, fmt.Errorf("scim: looking up %s: %w", l.TargetID, err)
		}
	} else {
		identifier := l.Identifier
		if identifier == "" {
			identifier = userName(u)
		}
		if identifier == "" {
			return reconcile.Found{NoIdentifier: true}, nil
		}
		var ok bool
		var err error
		if found, ok, err = c.find(ctx, identifier); err != nil {
			return reconcile.Found{}, fmt.Errorf("scim: looking up %s: %w", identifier, err)
		}
		if !ok {
			return reconcile.Found{Missing: true}, nil
		}
	}
	f := reconcile.Found{Record: found}
	if active := found.Active == nil || *found.Active; active == u.Blocked {
		f.Drift = append(f.Drift, "blocked")
	}
	if len(u.Emails) > 0 {
		has := false
		for _, e := range found.Emails {
			has = has || strings.EqualFold(e.Value, u.Emails[0].Value)
		}
		if !has {
			f.Drift = append(f.Drift, "email")
		}
	}
	return f, nil
}
