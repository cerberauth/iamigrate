package keycloak

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/exportrecord"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/progress"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
	"github.com/cerberauth/iamigrate/pkg/storage"
)

// UserExistsCode is the ImportError code for a user whose username or
// email is already taken in the realm.
const UserExistsCode = "USER_EXISTS"

// ExportOptions configures reading users out of a Keycloak realm export as
// a source.
type ExportOptions struct {
	connector.BaseExportOptions
	// Path is a `kc.sh export --realm <name>` output: the --file JSON file,
	// or the --dir directory.
	Path string
	// Mapping's export.record strategy, if it has one, sees each user
	// representation as the realm export holds it, keyed by its ID, before it
	// is mapped. Its credentials are not sent to the handler.
	Mapping mapping.Mapping
	// Organizations also exports the realm's organizations, its realm roles,
	// and who has them (see Connector.Directory).
	Organizations bool
	// GroupsAsOrganizations takes the organizations from the realm's
	// top-level groups rather than from its organizations.
	GroupsAsOrganizations bool
	// ClientRoles exports the roles of the realm's own clients too, named
	// "<client>:<role>".
	ClientRoles bool
}

// recordChunk is how many user representations are gathered before they
// go through export.record, which sends them in batches of the handler's
// batch size.
const recordChunk = 500

// Connector is the Keycloak SourceConnector and TargetConnector.
type Connector struct {
	// Client is the Admin API client Import and Verify use. Export reads a
	// realm export file and doesn't need one.
	Client *Client
	// dir is the organizations and roles the last Export read, if asked to.
	dir *connector.Directory
}

// New returns a Keycloak connector using client.
func New(client *Client) *Connector {
	return &Connector{Client: client}
}

// Name is the connector's identifier, as used for --source/--target.
const Name = "keycloak"

func (*Connector) Name() string { return Name }

// Directory returns the organizations and roles the last Export read, nil
// when it wasn't asked for them (ExportOptions.Organizations).
func (c *Connector) Directory() *connector.Directory { return c.dir }

// Capabilities declares Keycloak's import support: the algorithms of its
// built-in password hash providers (PBKDF2 with sha1/sha256/sha512, and
// Argon2), and TOTP, the only MFA credential Keycloak verifies from an
// imported secret. Organizations and roles aren't imported yet.
func (*Connector) Capabilities() connector.Capabilities {
	return connector.Capabilities{
		LoginIdentifiers: map[cmf.Identifier]int{cmf.IdentifierEmail: 1, cmf.IdentifierUsername: 1, cmf.IdentifierPhone: 0},
		HashAlgorithms:   []cmf.Algorithm{cmf.AlgPBKDF2, cmf.AlgArgon2},
		MFATypes:         []cmf.MFAType{cmf.MFATOTP},
		SupportsOrgs:     false,
		SupportsRoles:    false,
		// A user it already has is updated through the Admin API, replaced
		// or merged (see update).
		SupportsUpsert: true,
		SupportsMerge:  true,
		// POST /users ignores the "id" it's given and generates one.
		SupportsCustomID: false,
		// Any of them can be the Keycloak username.
		PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierEmail, cmf.IdentifierUsername, cmf.IdentifierPhone},
	}
}

// maxAttributeNameLen is the longest user attribute name Keycloak
// accepts; a longer one makes it fail the request with an HTTP 500.
const maxAttributeNameLen = 255

// attrFirstName and attrLastName are the Keycloak name fields.
const (
	attrFirstName = "firstName"
	attrLastName  = "lastName"
	attrUsername  = "username"
	attrEmail     = "email"
)

// profileAttributes are the user fields Keycloak keeps in its own
// columns: an attribute with one of these names is dropped silently
// instead of being stored.
var profileAttributes = []string{attrUsername, attrEmail, attrFirstName, attrLastName}

// ValidateUser applies Keycloak's user attribute rules to u, offline,
// beyond the hash algorithm/MFA type checks Capabilities already covers:
// every user_metadata and app_metadata key becomes an attribute, so its
// name must fit maxAttributeNameLen and mustn't shadow a profile field.
func (*Connector) ValidateUser(u cmf.User) []connector.Problem {
	var problems []connector.Problem
	// Keycloak keeps a phone as an attribute: only one that is the username
	// logs in.
	if len(u.Phones) > 0 && (len(u.Emails) > 0 || u.Username != "") {
		problems = append(problems, connector.Problem{
			SourceID: u.SourceID, Field: "phones",
			Rule: connector.NotALoginRule + "Keycloak stores a phone number as an attribute", Value: u.Phones[0].Value,
		})
	}
	for _, md := range []struct {
		field string
		m     map[string]any
	}{{"user_metadata", u.UserMetadata}, {"app_metadata", u.AppMetadata}} {
		keys := make([]string, 0, len(md.m))
		for k := range md.m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if utf8.RuneCountInString(k) > maxAttributeNameLen {
				problems = append(problems, connector.Problem{
					SourceID: u.SourceID, Field: md.field,
					Rule:  fmt.Sprintf("attribute name must be at most %d characters", maxAttributeNameLen),
					Value: fmt.Sprintf("%d characters", utf8.RuneCountInString(k)),
				})
			}
			if slices.Contains(profileAttributes, k) {
				problems = append(problems, connector.Problem{
					SourceID: u.SourceID, Field: md.field,
					Rule: "attribute name is reserved by Keycloak and would be dropped silently", Value: k,
				})
			}
		}
	}
	return problems
}

// Export streams every user of a `kc.sh export` realm export into w as
// CMF users. Service account users are skipped.
func (c *Connector) Export(ctx context.Context, w *cmf.Writer, eo connector.ExportOptions) (connector.Manifest, error) {
	manifest := connector.Manifest{
		HashAlgorithmCounts:  map[cmf.Algorithm]int{},
		NonPortableMFACounts: map[cmf.MFAType]int{},
	}
	opts, ok := eo.(ExportOptions)
	if !ok {
		return manifest, fmt.Errorf("keycloak: Export requires keycloak.ExportOptions, got %T", eo)
	}
	files, err := exportFiles(ctx, opts.Path)
	if err != nil {
		return manifest, err
	}
	c.dir = nil
	var dir *directory
	if opts.Organizations {
		if dir, err = readDirectory(ctx, files, opts); err != nil {
			return manifest, err
		}
		c.dir = &dir.Directory
	}
	bar := progress.FromContext(ctx)
	records, err := exportrecord.New(ctx, opts.Mapping, "credentials")
	if err != nil {
		return manifest, err
	}

	emit := func(rep userRepresentation) error {
		u, skipReason, err := userFromRepresentation(rep, Name)
		if err != nil {
			return err
		}
		if skipReason != "" {
			manifest.SkippedRecords = append(manifest.SkippedRecords, connector.SkippedRecord{
				SourceID: rep.ID, Reason: skipReason,
			})
			return nil
		}
		dir.apply(&u, rep)
		if err := w.WriteUser(u); err != nil {
			return fmt.Errorf("keycloak: writing user %s: %w", u.SourceID, err)
		}
		manifest.RecordCount++
		if u.Password != nil {
			manifest.HashAlgorithmCounts[u.Password.Algorithm]++
		}
		for _, f := range u.MFAFactors {
			if !f.Portable {
				manifest.NonPortableMFACounts[f.Type]++
			}
		}
		return nil
	}
	var pending []userRepresentation
	flush := func() error {
		kept, dropped, err := exportrecord.Apply(ctx, records, pending, func(r userRepresentation) string { return r.ID })
		pending = pending[:0]
		if err != nil {
			return err
		}
		manifest.SkippedRecords = append(manifest.SkippedRecords, dropped...)
		bar.Add(len(dropped))
		for _, rep := range kept {
			bar.Add(1)
			if err := emit(rep); err != nil {
				return err
			}
		}
		return nil
	}

	for _, path := range files {
		f, err := storage.Open(ctx, path)
		if err != nil {
			return manifest, err
		}
		err = readExportUsers(f, func(rep userRepresentation) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if records == nil {
				bar.Add(1)
				return emit(rep)
			}
			if pending = append(pending, rep); len(pending) >= recordChunk {
				return flush()
			}
			return nil
		})
		f.Close()
		if err != nil {
			return manifest, fmt.Errorf("%s: %w", path, err)
		}
	}
	if err := flush(); err != nil {
		return manifest, err
	}

	return manifest, nil
}

// Import creates one Keycloak user per CMF user via the Admin API.
func (c *Connector) Import(ctx context.Context, r *cmf.Reader, m mapping.Mapping, opts connector.ImportOptions) (connector.ImportReport, error) {
	applier, err := importprep.New(m, c.CheckTargetField, hooks.FromContext(ctx), importprep.WithPrimaryIdentifiers(c.Capabilities().PrimaryIdentifiers), importprep.WithTarget(Name), importprep.WithCapabilities(c.Capabilities()))
	if err != nil {
		return connector.ImportReport{}, err
	}
	tr := importprep.NewReader(ctx, r, applier)
	tr.CountLogins(c.Capabilities().LoginIdentifiers)
	var report connector.ImportReport
	bar := progress.FromContext(ctx)
	if err := c.checkProviders(ctx, m.Providers); err != nil {
		return report, err
	}
	// The federated identities of the batch's users, by source ID.
	links := map[string][]connector.FederatedLink{}
	unmapped := map[string][]connector.PendingLink{}
	userNames := map[string]string{}

	for {
		select {
		case <-ctx.Done():
			return report, ctx.Err()
		default:
		}

		batch, err := tr.ReadBatch()
		if err == io.EOF {
			break
		}
		if err != nil {
			return report, err
		}

		// The batch's users are all built before any is sent, for
		// import.payload to see them together.
		var sources []string
		var bodies []any
		var allFlags []userFlags
		for _, p := range batch {
			bar.Add(1)
			rep, flags, err := buildUser(p.User)
			if err != nil {
				report.Failed = append(report.Failed, connector.ImportError{
					SourceID: p.User.SourceID, Code: "TRANSLATION_ERROR", Message: err.Error(),
				})
				continue
			}
			applyFields(&rep, p.Fields)
			links[p.User.SourceID], unmapped[p.User.SourceID] = connector.FederatedLinks(p.User, m.Providers)
			userNames[p.User.SourceID] = rep.Username
			sources, bodies, allFlags = append(sources, p.User.SourceID), append(bodies, rep), append(allFlags, flags)
		}
		if bodies, err = applier.Payloads(ctx, sources, bodies); err != nil {
			return report, err
		}

		for i, source := range sources {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			h, err := c.Client.do(ctx, http.MethodPost, c.Client.adminPath("/users"), bodies[i], nil)
			var targetID string
			if err != nil && isConflictError(err) && (opts.Upsert || opts.Merge) {
				// The user exists: update it instead, replacing or merging.
				id, uerr := c.update(ctx, bodies[i], opts.Merge)
				if uerr != nil {
					report.Failed = append(report.Failed, connector.ImportError{
						SourceID: source, Code: "REQUEST_ERROR", Message: uerr.Error(),
					})
					continue
				}
				targetID, err = id, nil
				if opts.Merge {
					report.Merged = append(report.Merged, source)
				} else {
					report.Upserted = append(report.Upserted, source)
				}
			}
			if err != nil {
				code := "REQUEST_ERROR"
				if isConflictError(err) {
					code = UserExistsCode
				}
				report.Failed = append(report.Failed, connector.ImportError{
					SourceID: source, Code: code, Message: err.Error(),
				})
				continue
			}

			report.Succeeded = append(report.Succeeded, source)
			report.PendingLinks = append(report.PendingLinks, unmapped[source]...)
			// Keycloak generates the user's ID, and names it only in the
			// Location of the new user.
			if loc := h.Get("Location"); loc != "" {
				targetID = path.Base(loc)
			}
			if targetID != "" {
				report.SetTargetID(source, targetID)
				if err := c.link(ctx, targetID, userNames[source], links[source]); err != nil {
					report.Failed = append(report.Failed, connector.ImportError{SourceID: source, Code: connector.LinkFailedCode, Message: err.Error()})
				}
			}
			flags := allFlags[i]
			if flags.requiresPasswordReset {
				report.RequiresPasswordReset = append(report.RequiresPasswordReset, source)
			}
			if flags.requiresReenrollment {
				report.RequiresReenrollment = append(report.RequiresReenrollment, source)
			}
			if flags.requiresRecoveryCodeRegen {
				report.RequiresRecoveryCodeRegen = append(report.RequiresRecoveryCodeRegen, source)
			}
		}
	}

	tr.Report(&report)
	tr.ReportLogins(&report)
	return report, nil
}

// Verify reconciles every CMF user against the live realm, looking each
// one up by email when they have one, else by the username Import gave
// them (their username, else their phone).
func (c *Connector) Verify(ctx context.Context, r *cmf.Reader) (connector.DiffReport, error) {
	return reconcile.Run(ctx, r, c.check)
}

// check looks u up by l's target ID, or by l's identifier (an email when it
// has an @, else a username), or else as Verify says, and compares whether
// the user is enabled.
func (c *Connector) check(ctx context.Context, u cmf.User, l reconcile.Lookup) (reconcile.Found, error) {
	var found []userRepresentation
	if l.TargetID != "" {
		var rep userRepresentation
		if err := c.Client.doJSON(ctx, http.MethodGet, c.Client.adminPath("/users/"+url.PathEscape(l.TargetID)), nil, &rep); err != nil {
			var apiErr *APIError
			if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
				return reconcile.Found{Missing: true}, nil
			}
			return reconcile.Found{}, fmt.Errorf("keycloak: looking up %s: %w", u.SourceID, err)
		}
		found = []userRepresentation{rep}
	} else {
		query := url.Values{"exact": {jsonTrue}, "briefRepresentation": {jsonTrue}}
		switch {
		case l.Identifier != "" && strings.Contains(l.Identifier, "@"):
			query.Set("email", l.Identifier)
		case l.Identifier != "":
			query.Set("username", l.Identifier)
		case len(u.Emails) > 0:
			query.Set("email", u.Emails[0].Value)
		case loginUsername(u) != "":
			query.Set("username", loginUsername(u))
		default:
			return reconcile.Found{NoIdentifier: true}, nil
		}
		if err := c.Client.doJSON(ctx, http.MethodGet, c.Client.adminPath("/users?"+query.Encode()), nil, &found); err != nil {
			return reconcile.Found{}, fmt.Errorf("keycloak: looking up %s: %w", u.SourceID, err)
		}
	}
	if len(found) == 0 {
		return reconcile.Found{Missing: true}, nil
	}
	f := reconcile.Found{Record: found[0]}
	if found[0].Enabled == u.Blocked {
		f.Drift = []string{"blocked"}
	}
	return f, nil
}
