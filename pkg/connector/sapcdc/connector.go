// Package sapcdc implements the SAP Customer Data Cloud (Gigya) source and
// target connector over its REST API.
package sapcdc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/progress"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
	"github.com/cerberauth/iamigrate/pkg/stdformat"
)

// Name is the connector's identifier, as used for --source/--target.
const Name = "sap-cdc"

// The error codes the connector tells apart.
const (
	codeUIDExists     = 400003 // unique identifier exists
	codeLoginIDExists = 403043 // login identifier exists
	codeUnknownUser   = 403005 // unknown user
)

// UserExistsCode is the ImportError code of an account the site already has.
const UserExistsCode = "USER_EXISTS"

const requestErrorCode = "REQUEST_ERROR"

// keyUID names an account's ID in calls.
const keyUID = "UID"

// importWorkers is how many accounts are imported at once: the API takes one
// per call.
const importWorkers = 8

// Connector is the SAP Customer Data Cloud SourceConnector and
// TargetConnector.
type Connector struct {
	Client *Client
}

// New returns a connector using client.
func New(client *Client) *Connector { return &Connector{Client: client} }

func (*Connector) Name() string { return Name }

// Capabilities declares the password hashes importFullAccount takes. TFA
// enrollments can't be imported.
func (*Connector) Capabilities() connector.Capabilities {
	return connector.Capabilities{
		HashAlgorithms: []cmf.Algorithm{
			cmf.AlgBcrypt, cmf.AlgPBKDF2, cmf.AlgArgon2, cmf.AlgMD5, cmf.AlgSHA1, cmf.AlgSHA256, cmf.AlgSHA512,
		},
		SupportsCustomID:   true,
		SupportsUpsert:     true,
		PrimaryIdentifiers: []cmf.Identifier{cmf.IdentifierEmail, cmf.IdentifierUsername, cmf.IdentifierPhone},
		LoginIdentifiers:   map[cmf.Identifier]int{cmf.IdentifierEmail: connector.AnyNumber, cmf.IdentifierUsername: 1, cmf.IdentifierPhone: 1},
	}
}

// ValidateUser applies what CDC would refuse, offline.
func (*Connector) ValidateUser(u cmf.User) []connector.Problem {
	var problems []connector.Problem
	add := func(field, rule, value string) {
		problems = append(problems, connector.Problem{SourceID: u.SourceID, Field: field, Rule: rule, Value: value})
	}
	if u.Username == "" && len(u.Emails) == 0 && len(u.Phones) == 0 {
		add("emails", "needs a username, email or phone number to sign in with", "")
	}
	if len(u.Phones) > 0 && !stdformat.IsE164(u.Phones[0].Value) {
		add("phones", "must be an ITU-T E.164 number such as +14155550123", u.Phones[0].Value)
	}
	if u.Password != nil && u.Password.Portable {
		if _, err := fromCMF(*u.Password); err != nil {
			add("password", strings.TrimPrefix(err.Error(), "sap-cdc: "), string(u.Password.Algorithm))
		}
	}
	return problems
}

// CheckTargetField accepts a field of data, profile or preferences.
func (*Connector) CheckTargetField(path string) error {
	for _, root := range []string{"data", "profile", keyPreferences} {
		if _, ok := importprep.Under(path, root); ok {
			return nil
		}
	}
	return importprep.ErrNotSettable(Name, path, "data.<key>, profile.<key> and preferences.<key>")
}

// IsConflict reports an account the site already has.
func (*Connector) IsConflict(e connector.ImportError) bool { return e.Code == UserExistsCode }

// importRequest is an accounts.importFullAccount call, the objects sent as
// JSON parameters. An import.payload hook sees it.
type importRequest struct {
	UID          string              `json:"uid,omitempty"`
	CreateUID    bool                `json:"createUID,omitempty"`
	ImportPolicy string              `json:"importPolicy"`
	LoginIDs     map[string]any      `json:"loginIds,omitempty"`
	Emails       map[string][]string `json:"emails,omitempty"`
	PhoneNumber  string              `json:"phoneNumber,omitempty"`
	Profile      map[string]any      `json:"profile,omitempty"`
	Data         map[string]any      `json:"data,omitempty"`
	Preferences  map[string]any      `json:"preferences,omitempty"`
	Created      string              `json:"created,omitempty"`
	IsActive     bool                `json:"isActive"`
	IsRegistered bool                `json:"isRegistered"`
	IsVerified   bool                `json:"isVerified"`
	Password     *importPassword     `json:"password,omitempty"`
}

// buildRequest translates a CMF user. The returned flag is set for a user
// imported without a password, who has to reset it.
func buildRequest(u cmf.User, upsert bool) (importRequest, bool, error) {
	req := importRequest{
		UID: u.TargetID(Name), ImportPolicy: "insert",
		Profile: map[string]any{}, Data: map[string]any{},
		IsActive: !u.Blocked, IsRegistered: true,
	}
	req.CreateUID = req.UID == ""
	if upsert {
		req.ImportPolicy = "upsert"
	}
	var verified, unverified []string
	for _, e := range u.Emails {
		if e.Verified {
			verified = append(verified, e.Value)
			req.IsVerified = true
		} else {
			unverified = append(unverified, e.Value)
		}
	}
	ids := map[string]any{}
	if u.Username != "" {
		ids["username"] = u.Username
	}
	if len(verified) > 0 {
		ids["emails"] = verified
	}
	if len(unverified) > 0 {
		ids["unverifiedEmails"] = unverified
	}
	req.LoginIDs = ids
	if len(u.Emails) > 0 {
		req.Emails = map[string][]string{"verified": verified, "unverified": unverified}
		req.Profile["email"] = u.Emails[0].Value
	}
	if len(u.Phones) > 0 {
		req.PhoneNumber = u.Phones[0].Value
	}
	for k, v := range u.UserMetadata {
		req.Profile[k] = v
	}
	for k, v := range map[string]string{
		"firstName": u.Profile.GivenName, "lastName": u.Profile.FamilyName, "name": u.Profile.Name,
		"nickname": u.Profile.Nickname, "photoURL": u.Profile.Picture, "locale": u.Profile.Locale, "username": u.Username,
	} {
		if v != "" {
			req.Profile[k] = v
		}
	}
	for k, v := range u.AppMetadata {
		switch k {
		case keyPreferences:
			if m, ok := v.(map[string]any); ok {
				req.Preferences = m
			} else {
				req.Data[k] = v
			}
		case keyCreated:
			if s, ok := v.(string); ok {
				req.Created = s
			} else {
				req.Data[k] = v
			}
		case keyLastLogin:
		default:
			req.Data[k] = v
		}
	}
	if u.Password == nil || !u.Password.Portable {
		return req, true, nil
	}
	p, err := fromCMF(*u.Password)
	if err != nil {
		return importRequest{}, false, err
	}
	req.Password = &p
	return req, false, nil
}

// applyFields writes the target fields over what buildRequest put there.
func applyFields(req *importRequest, fields []importprep.Field) {
	for _, f := range fields {
		for root, m := range map[string]*map[string]any{"data": &req.Data, "profile": &req.Profile, keyPreferences: &req.Preferences} {
			if k, ok := importprep.Under(f.Path, root); ok {
				if *m == nil {
					*m = map[string]any{}
				}
				(*m)[k] = f.Value
			}
		}
	}
}

// params renders the request as call parameters: objects as JSON.
func params(body any) (url.Values, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	out := url.Values{}
	for k, v := range fields {
		var s string
		if json.Unmarshal(v, &s) == nil {
			out.Set(k, s)
		} else {
			out.Set(k, string(v))
		}
	}
	return out, nil
}

// Import creates one account per user with accounts.importFullAccount,
// several at a time.
func (c *Connector) Import(ctx context.Context, r *cmf.Reader, m mapping.Mapping, opts connector.ImportOptions) (connector.ImportReport, error) {
	applier, err := importprep.New(m, c.CheckTargetField, hooks.FromContext(ctx), importprep.WithPrimaryIdentifiers(c.Capabilities().PrimaryIdentifiers), importprep.WithTarget(Name), importprep.WithCapabilities(c.Capabilities()))
	if err != nil {
		return connector.ImportReport{}, err
	}
	tr := importprep.NewReader(ctx, r, applier)
	tr.CountLogins(c.Capabilities().LoginIdentifiers)
	var report connector.ImportReport
	bar := progress.FromContext(ctx)

	type pending struct {
		source     string
		body       any
		reset, mfa bool
		uid        string
		links      []connector.PendingLink
	}
	run := func(batch []pending) {
		errs := make([]error, len(batch))
		var wg sync.WaitGroup
		slots := make(chan struct{}, importWorkers)
		for i := range batch {
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				defer bar.Add(1)
				batch[i].uid, errs[i] = c.importAccount(ctx, batch[i].body)
			}()
		}
		wg.Wait()
		for i, p := range batch {
			if errs[i] != nil {
				report.Failed = append(report.Failed, importError(p.source, errs[i]))
				continue
			}
			report.Succeeded = append(report.Succeeded, p.source)
			report.SetTargetID(p.source, p.uid)
			report.PendingLinks = append(report.PendingLinks, p.links...)
			if p.reset {
				report.RequiresPasswordReset = append(report.RequiresPasswordReset, p.source)
			}
			if p.mfa {
				report.RequiresReenrollment = append(report.RequiresReenrollment, p.source)
			}
		}
	}

	var batch []pending
	for {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		prepared, err := tr.ReadBatch()
		if err == io.EOF {
			break
		}
		if err != nil {
			return report, err
		}
		var sources []string
		var bodies []any
		var flags []pending
		for _, p := range prepared {
			req, reset, err := buildRequest(p.User, opts.Upsert)
			if err != nil {
				report.Failed = append(report.Failed, connector.ImportError{SourceID: p.User.SourceID, Code: "TRANSLATION_ERROR", Message: err.Error()})
				continue
			}
			applyFields(&req, p.Fields)
			sources, bodies = append(sources, p.User.SourceID), append(bodies, req)
			_, links := connector.FederatedLinks(p.User, nil)
			flags = append(flags, pending{reset: reset, mfa: len(p.User.MFAFactors) > 0, links: links})
		}
		if bodies, err = applier.Payloads(ctx, sources, bodies); err != nil {
			return report, err
		}
		for i := range sources {
			flags[i].source, flags[i].body = sources[i], bodies[i]
			batch = append(batch, flags[i])
		}
		for len(batch) >= importWorkers {
			run(batch[:importWorkers])
			batch = batch[importWorkers:]
		}
	}
	run(batch)
	tr.Report(&report)
	tr.ReportLogins(&report)
	return report, ctx.Err()
}

// importAccount sends one account, and returns its UID.
func (c *Connector) importAccount(ctx context.Context, body any) (string, error) {
	values, err := params(body)
	if err != nil {
		return "", err
	}
	var out struct {
		UID string `json:"UID"`
	}
	if err := c.Client.call(ctx, "accounts.importFullAccount", values, &out); err != nil {
		return "", err
	}
	if out.UID == "" {
		return values.Get("uid"), nil
	}
	return out.UID, nil
}

func importError(source string, err error) connector.ImportError {
	code := requestErrorCode
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		if apiErr.Code == codeUIDExists || apiErr.Code == codeLoginIDExists {
			code = UserExistsCode
		} else if apiErr.Code != 0 {
			code = strconv.Itoa(apiErr.Code)
		}
	}
	return connector.ImportError{SourceID: source, Code: code, Message: err.Error()}
}

// accountIncludes are the parts of an account getAccount asks for: by
// default the API leaves out the login identifiers and emails.
const accountIncludes = "profile,loginIDs,emails"

// getAccount reads the account uid, nil when the site has none.
func (c *Connector) getAccount(ctx context.Context, uid string) (*account, error) {
	var a account
	err := c.Client.call(ctx, "accounts.getAccountInfo", url.Values{keyUID: {uid}, "include": {accountIncludes}}, &a)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Code == codeUnknownUser {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// Verify reads every user back by UID and compares whether they are active
// and their email.
func (c *Connector) Verify(ctx context.Context, r *cmf.Reader) (connector.DiffReport, error) {
	return reconcile.Run(ctx, r, c.check)
}

func (c *Connector) check(ctx context.Context, u cmf.User, l reconcile.Lookup) (reconcile.Found, error) {
	uid := l.TargetID
	if uid == "" {
		uid = u.TargetID(Name)
	}
	a, err := c.getAccount(ctx, uid)
	if err != nil {
		return reconcile.Found{}, fmt.Errorf("sap-cdc: reading account %s: %w", uid, err)
	}
	if a == nil {
		return reconcile.Found{Missing: true}, nil
	}
	f := reconcile.Found{Record: map[string]any{keyUID: a.UID}}
	if active := a.IsActive == nil || *a.IsActive; active == u.Blocked {
		f.Drift = append(f.Drift, "blocked")
	}
	if len(u.Emails) > 0 {
		found := false
		for _, e := range emails(*a) {
			found = found || strings.EqualFold(e.Value, u.Emails[0].Value)
		}
		if !found {
			f.Drift = append(f.Drift, "email")
		}
	}
	return f, nil
}

// DeleteUsers deletes each user by UID with accounts.deleteAccount. On a dry
// run it only checks which exist.
func (c *Connector) DeleteUsers(ctx context.Context, users []connector.DeleteRequest, dryRun bool) (connector.RollbackReport, error) {
	report := connector.RollbackReport{DryRun: dryRun}
	for _, req := range users {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		source, uid := req.User.SourceID, req.TargetID
		if uid == "" {
			uid = req.User.TargetID(Name)
		}
		a, err := c.getAccount(ctx, uid)
		if err == nil && a != nil && !dryRun {
			err = c.Client.call(ctx, "accounts.deleteAccount", url.Values{keyUID: {uid}}, nil)
		}
		switch {
		case err != nil:
			report.Failed = append(report.Failed, importError(source, err))
		case a == nil:
			report.NotFound = append(report.NotFound, source)
		default:
			report.Deleted = append(report.Deleted, connector.DeletedUser{SourceID: source, TargetID: uid})
		}
	}
	return report, nil
}
