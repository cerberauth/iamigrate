package firebase

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/exportrecord"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/progress"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
)

const (
	// fieldEmail is the lookup field and payload key of an account email.
	fieldEmail = "email"

	// exportPageSize is the number of accounts requested per page during
	// Export; Firebase caps it at 1000.
	exportPageSize = 1000

	// importBatchSize is the most accounts one accounts:batchCreate request
	// takes.
	importBatchSize = 1000
)

// ExportOptions configures reading accounts out of a Firebase project as a
// source.
type ExportOptions struct {
	connector.BaseExportOptions
	// Scrypt is the project's password hash configuration (console: Users
	// > menu > Password hash parameters). Without it, password hashes are
	// still exported but marked non-portable, since nothing outside
	// Firebase could verify them.
	Scrypt *iamhash.FirebaseScryptConfig
	// Mapping's export.record strategy, if it has one, sees each account as
	// the project returned it, keyed by its localId, before it is mapped.
	// passwordHash and salt are not sent to the handler.
	Mapping mapping.Mapping
	// Organizations also exports the Identity Platform tenants as
	// organizations (see Connector.Directory), with their users.
	Organizations bool
}

// Connector is the Firebase Authentication SourceConnector and
// TargetConnector.
type Connector struct {
	Client *Client
	// dir is the organizations the last Export read, if asked to.
	dir *connector.Directory
}

// New returns a Firebase connector using client.
func New(client *Client) *Connector {
	return &Connector{Client: client}
}

// Name is the connector's identifier, as used for --source/--target.
const Name = "firebase"

func (*Connector) Name() string { return Name }

// Directory returns the tenants the last Export read, as organizations, nil
// when it wasn't asked for them (ExportOptions.Organizations).
func (c *Connector) Directory() *connector.Directory { return c.dir }

// Capabilities declares Firebase's import support: bcrypt and scrypt
// password hashes (its own modified scrypt as well as standard scrypt),
// and SMS second factors, the only kind accounts:batchCreate takes.
// Firebase has no organizations/roles concept.
func (*Connector) Capabilities() connector.Capabilities {
	return connector.Capabilities{
		LoginIdentifiers: map[cmf.Identifier]int{cmf.IdentifierEmail: 1, cmf.IdentifierUsername: 0, cmf.IdentifierPhone: 1},
		HashAlgorithms:   []cmf.Algorithm{cmf.AlgBcrypt, cmf.AlgScrypt},
		MFATypes:         []cmf.MFAType{cmf.MFASMS},
		SupportsOrgs:     false,
		SupportsRoles:    false,
		// The account's localId (uid).
		SupportsCustomID: true,
		// batchCreate's allowOverwrite.
		SupportsUpsert: true,
		// An account has an email and a phone number, no username.
		PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierEmail, cmf.IdentifierPhone},
	}
}

// Export streams every account of the Firebase project into w as CMF
// users, paginating with accounts:batchGet.
func (c *Connector) Export(ctx context.Context, w *cmf.Writer, eo connector.ExportOptions) (connector.Manifest, error) {
	manifest := connector.Manifest{
		HashAlgorithmCounts:  map[cmf.Algorithm]int{},
		NonPortableMFACounts: map[cmf.MFAType]int{},
	}
	opts, ok := eo.(ExportOptions)
	if !ok {
		return manifest, fmt.Errorf("firebase: Export requires firebase.ExportOptions, got %T", eo)
	}
	if opts.Scrypt != nil {
		if err := opts.Scrypt.Validate(); err != nil {
			return manifest, err
		}
	}
	records, err := exportrecord.New(ctx, opts.Mapping, "passwordHash", "salt")
	if err != nil {
		return manifest, err
	}

	c.dir = nil
	var tenants []tenant
	if opts.Organizations {
		if tenants, err = c.Client.listTenants(ctx); err != nil {
			return manifest, err
		}
		c.dir = &connector.Directory{Organizations: organizations(tenants)}
	}

	e := accountExport{client: c.Client, w: w, records: records, manifest: &manifest}
	if err := e.run(ctx, "", opts.Scrypt); err != nil {
		return manifest, err
	}
	for _, t := range tenants {
		// A tenant hashes passwords with its own parameters, not the
		// project's.
		scrypt, err := t.scrypt()
		if err != nil {
			return manifest, fmt.Errorf("firebase: tenant %s: %w", t.id(), err)
		}
		if err := e.run(ctx, t.id(), scrypt); err != nil {
			return manifest, err
		}
	}
	return manifest, nil
}

// accountExport writes accounts, the project's or a tenant's, as CMF users.
type accountExport struct {
	client   *Client
	w        *cmf.Writer
	records  *exportrecord.Filter
	manifest *connector.Manifest
}

// run exports the accounts of the tenant tenantID, or of the project itself
// when it is empty. A tenant's user is a member of it, and its source ID is
// "<tenant>:<localId>", as two tenants may hold the same localId.
func (e accountExport) run(ctx context.Context, tenantID string, scrypt *iamhash.FirebaseScryptConfig) error {
	bar := progress.FromContext(ctx)
	sourceID := func(a account) string {
		if tenantID == "" {
			return a.LocalID
		}
		return tenantID + ":" + a.LocalID
	}
	pageToken := ""
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		path := e.client.tenantAccountsPath(tenantID, ":batchGet") + "?maxResults=" + strconv.Itoa(exportPageSize)
		if pageToken != "" {
			path += "&nextPageToken=" + url.QueryEscape(pageToken)
		}
		var page struct {
			Users         []account `json:"users"`
			NextPageToken string    `json:"nextPageToken"`
		}
		if err := e.client.doJSON(ctx, http.MethodGet, path, nil, &page); err != nil {
			return fmt.Errorf("firebase: listing accounts: %w", err)
		}

		accounts, dropped, err := exportrecord.Apply(ctx, e.records, page.Users, sourceID)
		if err != nil {
			return err
		}
		e.manifest.SkippedRecords = append(e.manifest.SkippedRecords, dropped...)
		bar.Add(len(dropped))

		for _, a := range accounts {
			bar.Add(1)
			u, skipReason := userFromAccount(a, scrypt, Name)
			if skipReason != "" {
				e.manifest.SkippedRecords = append(e.manifest.SkippedRecords, connector.SkippedRecord{
					SourceID: sourceID(a), Reason: skipReason,
				})
				continue
			}
			u.SourceID = sourceID(a)
			if tenantID != "" {
				u.Memberships = []cmf.Membership{{Organization: tenantID}}
			}
			if err := e.w.WriteUser(u); err != nil {
				return fmt.Errorf("firebase: writing user %s: %w", u.SourceID, err)
			}
			e.manifest.RecordCount++
			if u.Password != nil {
				e.manifest.HashAlgorithmCounts[u.Password.Algorithm]++
			}
			for _, f := range u.MFAFactors {
				if !f.Portable {
					e.manifest.NonPortableMFACounts[f.Type]++
				}
			}
		}

		pageToken = page.NextPageToken
		if pageToken == "" {
			return nil
		}
	}
}

// batchCreateRequest is an accounts:batchCreate body. Its embedded hash
// parameters apply to every user in Users.
type batchCreateRequest struct {
	Users          []any `json:"users"`
	AllowOverwrite bool  `json:"allowOverwrite,omitempty"`
	SanityCheck    bool  `json:"sanityCheck"`
	iamhash.FirebaseHashParams
}

// batchCreateResponse lists the entries accounts:batchCreate rejected.
type batchCreateResponse struct {
	Error []struct {
		Index   int    `json:"index"`
		Message string `json:"message"`
	} `json:"error"`
}

// pendingBatch accumulates accounts sharing one hash configuration, with
// the bookkeeping to attribute the response back to CMF users.
type pendingBatch struct {
	params   iamhash.FirebaseHashParams
	accounts []account
	sources  []string
	flags    []userFlags
}

// Import creates the CMF users through accounts:batchCreate. A request can
// only declare one hash algorithm and configuration, so users are grouped
// by theirs and each group is sent in batches of up to 1000.
func (c *Connector) Import(ctx context.Context, r *cmf.Reader, m mapping.Mapping, opts connector.ImportOptions) (connector.ImportReport, error) {
	applier, err := importprep.New(m, c.CheckTargetField, hooks.FromContext(ctx), importprep.WithPrimaryIdentifiers(c.Capabilities().PrimaryIdentifiers), importprep.WithTarget(Name), importprep.WithCapabilities(c.Capabilities()))
	if err != nil {
		return connector.ImportReport{}, err
	}
	tr := importprep.NewReader(ctx, r, applier)
	tr.CountLogins(c.Capabilities().LoginIdentifiers)
	var report connector.ImportReport
	bar := progress.FromContext(ctx)

	var order []iamhash.FirebaseHashParams
	batches := map[iamhash.FirebaseHashParams]*pendingBatch{}
	// The federated identities no provider is named for, by source ID.
	pending := map[string][]connector.PendingLink{}

	for {
		select {
		case <-ctx.Done():
			return report, ctx.Err()
		default:
		}

		u, fields, err := tr.ReadUser()
		if err == io.EOF {
			break
		}
		if err != nil {
			return report, err
		}
		bar.Add(1)

		a, params, flags, err := buildAccount(u)
		if err != nil {
			report.Failed = append(report.Failed, connector.ImportError{
				SourceID: u.SourceID, Code: "TRANSLATION_ERROR", Message: err.Error(),
			})
			continue
		}
		if err := applyFields(&a, fields); err != nil {
			report.Failed = append(report.Failed, connector.ImportError{
				SourceID: u.SourceID, Code: "TRANSLATION_ERROR", Message: err.Error(),
			})
			continue
		}

		links, unmapped := connector.FederatedLinks(u, m.Providers)
		addFederated(&a, links)
		if len(unmapped) > 0 {
			pending[u.SourceID] = unmapped
		}

		b, ok := batches[params]
		if !ok {
			b = &pendingBatch{params: params}
			batches[params] = b
			order = append(order, params)
		}
		b.accounts = append(b.accounts, a)
		b.sources = append(b.sources, u.SourceID)
		b.flags = append(b.flags, flags)

		if len(b.accounts) == importBatchSize {
			if err := c.flush(ctx, applier, b, opts.Upsert, &report); err != nil {
				return report, err
			}
			*b = pendingBatch{params: params}
		}
	}

	for _, params := range order {
		if b := batches[params]; len(b.accounts) > 0 {
			if err := c.flush(ctx, applier, b, opts.Upsert, &report); err != nil {
				return report, err
			}
		}
	}
	for _, id := range report.Succeeded {
		report.PendingLinks = append(report.PendingLinks, pending[id]...)
	}
	tr.Report(&report)
	tr.ReportLogins(&report)
	return report, nil
}

// flush sends one batch and records each of its users as succeeded or
// failed in report. It returns an error only when ctx is done or an
// import.payload hook fails; a failed request fails the batch's users and
// the import carries on.
func (c *Connector) flush(ctx context.Context, applier *importprep.Applier, b *pendingBatch, upsert bool, report *connector.ImportReport) error {
	users := make([]any, len(b.accounts))
	for i, a := range b.accounts {
		users[i] = a
	}
	users, err := applier.Payloads(ctx, b.sources, users)
	if err != nil {
		return err
	}
	req := batchCreateRequest{
		Users:              users,
		AllowOverwrite:     upsert,
		SanityCheck:        true,
		FirebaseHashParams: b.params,
	}
	var resp batchCreateResponse
	if err := c.Client.doJSON(ctx, http.MethodPost, c.Client.projectPath(":batchCreate"), req, &resp); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, id := range b.sources {
			report.Failed = append(report.Failed, connector.ImportError{
				SourceID: id, Code: "REQUEST_ERROR", Message: err.Error(),
			})
		}
		return nil
	}

	rejected := map[int]string{}
	for _, e := range resp.Error {
		rejected[e.Index] = e.Message
	}
	for i, id := range b.sources {
		if msg, bad := rejected[i]; bad {
			report.Failed = append(report.Failed, connector.ImportError{
				SourceID: id, Code: errorCode(msg), Message: msg,
			})
			continue
		}
		report.Succeeded = append(report.Succeeded, id)
		report.SetTargetID(id, b.accounts[i].LocalID)
		if b.flags[i].requiresPasswordReset {
			report.RequiresPasswordReset = append(report.RequiresPasswordReset, id)
		}
		if b.flags[i].requiresReenrollment {
			report.RequiresReenrollment = append(report.RequiresReenrollment, id)
		}
	}
	return nil
}

// importErrorCode is the ImportError code for a batchCreate entry error
// whose message doesn't start with an error code.
const importErrorCode = "IMPORT_ERROR"

// errorCodeRE matches the leading UPPER_SNAKE error code some batchCreate
// messages start with, e.g. "DUPLICATE_EMAIL : the email is in use".
var errorCodeRE = regexp.MustCompile(`^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+\b`)

// errorCode returns the error code a batchCreate entry error starts with.
// Firebase's messages are free-form (the emulator, for one, says "localId
// belongs to an existing account"), so a message without a leading code
// gets the generic importErrorCode rather than a word of its prose.
func errorCode(msg string) string {
	if code := errorCodeRE.FindString(msg); code != "" {
		return code
	}
	return importErrorCode
}

// Verify reconciles every CMF user against the live project by looking up
// their email, else phone number, with accounts:lookup, and comparing
// whether the account is disabled and its email verified.
func (c *Connector) Verify(ctx context.Context, r *cmf.Reader) (connector.DiffReport, error) {
	return reconcile.Run(ctx, r, c.check)
}

// check looks u up by l's target ID (its uid), or by l's identifier (a phone
// number when it starts with +, else an email), or else by its email or
// phone, and compares whether the account is disabled and, looked up by
// email or uid, its email verified.
func (c *Connector) check(ctx context.Context, u cmf.User, l reconcile.Lookup) (reconcile.Found, error) {
	field, value := loginIdentifier(u)
	switch {
	case l.TargetID != "":
		field, value = "localId", l.TargetID
	case strings.HasPrefix(l.Identifier, "+"):
		field, value = "phoneNumber", l.Identifier
	case l.Identifier != "":
		field, value = fieldEmail, l.Identifier
	}
	if value == "" {
		return reconcile.Found{NoIdentifier: true}, nil
	}
	var found struct {
		Users []account `json:"users"`
	}
	body := map[string][]string{field: {value}}
	if err := c.Client.doJSON(ctx, http.MethodPost, c.Client.projectPath(":lookup"), body, &found); err != nil {
		return reconcile.Found{}, fmt.Errorf("firebase: looking up %s: %w", value, err)
	}
	if len(found.Users) == 0 {
		return reconcile.Found{Missing: true}, nil
	}

	f := reconcile.Found{Record: found.Users[0]}
	if found.Users[0].Disabled != u.Blocked {
		f.Drift = append(f.Drift, "blocked")
	}
	if (field == fieldEmail || field == "localId") && len(u.Emails) > 0 && found.Users[0].EmailVerified != u.Emails[0].Verified {
		f.Drift = append(f.Drift, "email_verified")
	}
	return f, nil
}
