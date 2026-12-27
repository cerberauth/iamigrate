package auth0

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/progress"
)

// Auth0 keeps several database credentials on one account by linking
// database users: each local linked identity is imported as a user of its
// own, then linked into the primary one. A social or enterprise user can't
// be created through the Management API, so a federated identity can only be
// linked once the person has first signed in with it.

// pendingLinksKey is the app_metadata key naming the federated identities to
// link into a user, for a post-login Action to act on.
const pendingLinksKey = "iamigrate_pending_links"

// linkedKeySeparator separates the source ID and the index in the key the
// import record of a linked identity is tracked by.
const linkedKeySeparator = "\x00linked\x00"

// LinkFailedCode is connector.LinkFailedCode.
const LinkFailedCode = connector.LinkFailedCode

// linkedUserID is the user_id of the index-th linked identity of the user
// with user_id primary, the same on every run.
func linkedUserID(primary string, index int) string {
	id := importUserID(primary) + "_linked_" + strconv.Itoa(index)
	if len(id) <= maxUserIDLen {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// localLinks returns u's local linked identities, as the users to import
// for them, keyed by the index linkedUserID takes.
func localLinks(u cmf.User) []cmf.User {
	var out []cmf.User
	for _, l := range u.LinkedIdentities {
		if l.Kind != cmf.LinkLocal {
			continue
		}
		index := len(out) + 1
		out = append(out, cmf.User{
			SourceID: u.SourceID + linkedKeySeparator + strconv.Itoa(index),
			Emails:   l.Emails, Phones: l.Phones, Username: l.Username,
			Password: l.Password, MFAFactors: l.MFAFactors, Blocked: u.Blocked,
			TargetIDs: map[string]string{Name: linkedUserID(u.TargetID(Name), index)},
		})
	}
	return out
}

// linkIndex is the index linkedUserID takes for a user localLinks returned.
func linkIndex(l cmf.User) int {
	_, index, _ := strings.Cut(l.SourceID, linkedKeySeparator)
	n, _ := strconv.Atoi(index)
	return n
}

// withPendingLinks returns u naming its federated identities in its
// app_metadata, and those identities.
func withPendingLinks(u cmf.User) (cmf.User, []connector.PendingLink) {
	var links []connector.PendingLink
	var hint []any
	for _, l := range u.LinkedIdentities {
		if l.Kind != cmf.LinkFederated {
			continue
		}
		links = append(links, connector.PendingLink{SourceID: u.SourceID, Provider: l.Provider, Subject: l.Subject})
		hint = append(hint, map[string]any{"provider": l.Provider, "subject": l.Subject})
	}
	if len(links) > 0 {
		md := maps.Clone(u.AppMetadata)
		if md == nil {
			md = map[string]any{}
		}
		md[pendingLinksKey] = hint
		u.AppMetadata = md
	}
	return u, links
}

// link is one linked identity to attach to its account after the import.
type link struct {
	sourceID string // the account's
	key      string // the linked identity's import record
	primary  string // the account's user_id in the payload
	userID   string // the linked identity's user_id in the payload
}

// describeLink names the linked identity of a record key in an error.
func describeLink(key string) (sourceID, name string) {
	sourceID, index, _ := strings.Cut(key, linkedKeySeparator)
	return sourceID, "linked identity " + index
}

// foldLinked takes the linked identities' records out of report, turning
// their failures into their accounts' ones, and returns the links to make:
// those whose two users are there, either just imported or already existing.
func foldLinked(report *connector.ImportReport, links []link) []link {
	there := map[string]bool{}
	for _, id := range report.Succeeded {
		there[id] = true
	}
	var failed []connector.ImportError
	for _, e := range report.Failed {
		if e.Code == DuplicatedUserCode {
			there[e.SourceID] = true
		}
		if !strings.Contains(e.SourceID, linkedKeySeparator) {
			failed = append(failed, e)
			continue
		}
		// An existing one, from an earlier run, is linked below.
		if e.Code == DuplicatedUserCode {
			continue
		}
		sourceID, name := describeLink(e.SourceID)
		failed = append(failed, connector.ImportError{
			SourceID: sourceID, Code: LinkFailedCode, Message: fmt.Sprintf("%s: %s: %s", name, e.Code, e.Message),
		})
	}
	report.Failed = failed
	report.PendingLinks = slices.DeleteFunc(report.PendingLinks, func(l connector.PendingLink) bool { return !there[l.SourceID] })

	isLinked := func(id string) bool { return strings.Contains(id, linkedKeySeparator) }
	report.Succeeded = slices.DeleteFunc(report.Succeeded, isLinked)
	maps.DeleteFunc(report.TargetIDs, func(id, _ string) bool { return isLinked(id) })
	for _, list := range []*[]string{&report.RequiresPasswordReset, &report.RequiresReenrollment, &report.RequiresRecoveryCodeRegen} {
		seen := map[string]bool{}
		out := (*list)[:0]
		for _, id := range *list {
			id, _, _ = strings.Cut(id, linkedKeySeparator)
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
		if len(out) > 0 {
			*list = out
		}
	}

	var ready []link
	for _, l := range links {
		if there[l.sourceID] && there[l.key] {
			ready = append(ready, l)
		}
	}
	return ready
}

// tenantIdentity is one of a tenant user's identities.
type tenantIdentity struct {
	Provider string `json:"provider"`
	UserID   any    `json:"user_id"`
}

func hasIdentity(identities []tenantIdentity, userID string) bool {
	return slices.ContainsFunc(identities, func(i tenantIdentity) bool {
		return i.Provider == providerDatabase && fmt.Sprint(i.UserID) == userID
	})
}

// runLinkPhase links the imported linked identities into their accounts. A
// link already made, by an earlier run, is left alone, so the phase can be
// run again after a crash.
func runLinkPhase(ctx context.Context, client *Client, connectionID string, links []link, concurrency int, report *connector.ImportReport) {
	if len(links) == 0 {
		return
	}
	// An account's links are made one after the other.
	var accounts []string
	byAccount := map[string][]link{}
	for _, l := range links {
		if _, ok := byAccount[l.sourceID]; !ok {
			accounts = append(accounts, l.sourceID)
		}
		byAccount[l.sourceID] = append(byAccount[l.sourceID], l)
	}

	errs := make([]error, len(accounts))
	tasks := make([]poolTask, len(accounts))
	for i, account := range accounts {
		own := byAccount[account]
		tasks[i] = func(ctx context.Context) (RateLimit, error) {
			rl, err := linkAccount(ctx, client, connectionID, own)
			errs[i] = err
			return rl, err
		}
	}
	progress.FromContext(ctx).Stage("linking identities", len(tasks))
	runPool(ctx, concurrency, tasks)
	for i, err := range errs {
		if err != nil {
			report.Failed = append(report.Failed, connector.ImportError{SourceID: accounts[i], Code: LinkFailedCode, Message: err.Error()})
		}
	}
}

func linkAccount(ctx context.Context, client *Client, connectionID string, links []link) (RateLimit, error) {
	path := "/users/" + url.PathEscape(targetUserID(links[0].primary))
	var account struct {
		Identities []tenantIdentity `json:"identities"`
	}
	var rl RateLimit
	err := retryTransient(ctx, isTransient, func() error {
		var err error
		rl, err = client.doJSON(ctx, http.MethodGet, path+"?fields="+keyIdentities, nil, &account)
		return err
	})
	if err != nil {
		return rl, fmt.Errorf("reading the account: %w", err)
	}
	var errs []error
	for _, l := range links {
		if hasIdentity(account.Identities, l.userID) {
			continue
		}
		body := map[string]any{"provider": providerDatabase, "connection_id": connectionID, keyUserID: l.userID}
		err := retryTransient(ctx, isRateLimited, func() error {
			var err error
			rl, err = client.doJSON(ctx, http.MethodPost, path+"/"+keyIdentities, body, nil)
			return err
		})
		if err != nil {
			_, name := describeLink(l.key)
			errs = append(errs, fmt.Errorf("linking %s: %w", name, err))
		}
	}
	return rl, errors.Join(errs...)
}

// unlinkAndDelete removes the linked identities of the account with user_id
// primary: each is unlinked, which makes it a user of its own again, and
// deleted. One that was never linked, or never imported, is no error.
func unlinkAndDelete(ctx context.Context, client *Client, primary string, u cmf.User) error {
	for i := range localLinks(u) {
		id := linkedUserID(primary, i+1)
		for _, path := range []string{
			"/users/" + url.PathEscape(targetUserID(primary)) + "/" + keyIdentities + "/" + providerDatabase + "/" + url.PathEscape(id),
			"/users/" + url.PathEscape(targetUserID(id)),
		} {
			err := retryTransient(ctx, isTransient, func() error {
				_, err := client.doJSON(ctx, http.MethodDelete, path, nil, nil)
				return err
			})
			// Unlinking what isn't linked is a 400, or a 404.
			var apiErr *APIError
			if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusBadRequest) {
				continue
			}
			if err != nil {
				return fmt.Errorf("deleting linked identity %d: %w", i+1, err)
			}
		}
	}
	return nil
}
