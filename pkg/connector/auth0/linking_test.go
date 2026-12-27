package auth0_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
	"github.com/cerberauth/iamigrate/pkg/strategy"
	"github.com/cerberauth/iamigrate/pkg/validate"
	"github.com/stretchr/testify/require"
)

// linkServer is a job server that also keeps which identities are linked
// into which user.
type linkServer struct {
	*jobServer
	mu     sync.Mutex
	linked map[string][]string // linked user_ids by account path
	calls  []string
}

func newLinkServer(t *testing.T) *linkServer {
	t.Helper()
	s := &linkServer{jobServer: newJobServer(t, nil), linked: map[string][]string{}}
	orig := s.Config.Handler
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if !strings.HasPrefix(path, "/users/") {
			orig.ServeHTTP(w, r)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		account, rest, _ := strings.Cut(strings.TrimPrefix(path, "/users/"), "/")
		switch {
		case r.Method == http.MethodGet:
			identities := []map[string]any{{"provider": "auth0", "user_id": strings.TrimPrefix(account, "auth0|")}}
			for _, id := range s.linked[account] {
				identities = append(identities, map[string]any{"provider": "auth0", "user_id": id})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"user_id": account, "email_verified": true, "given_name": "Test", "identities": identities})
		case r.Method == http.MethodPost:
			var body map[string]string
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			require.Equal(t, "auth0", body["provider"])
			require.Equal(t, "conn_1", body["connection_id"])
			s.calls = append(s.calls, "link "+account+" "+body["user_id"])
			s.linked[account] = append(s.linked[account], body["user_id"])
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete && rest != "":
			id := rest[strings.LastIndex(rest, "/")+1:]
			s.calls = append(s.calls, "unlink "+account+" "+id)
			i := slices.Index(s.linked[account], id)
			if i < 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			s.linked[account] = slices.Delete(s.linked[account], i, i+1)
		case r.Method == http.MethodDelete:
			s.calls = append(s.calls, "delete "+account)
			w.WriteHeader(http.StatusNoContent)
		}
	})
	return s
}

func linkedUser() cmf.User {
	u := bcryptUser("auth0|p1")
	second := bcryptUser("auth0|s1")
	u.LinkedIdentities = []cmf.LinkedIdentity{
		{Kind: cmf.LinkFederated, Provider: "google-oauth2", Subject: "42"},
		{Kind: cmf.LinkLocal, SourceID: "auth0|s1", Emails: second.Emails, Password: second.Password},
		{Kind: cmf.LinkLocal, Username: "nomail"},
	}
	return u
}

func importLinked(t *testing.T, s *linkServer, users ...cmf.User) connector.ImportReport {
	t.Helper()
	report, err := auth0.New(auth0.NewClient(s.URL, "tok")).Import(context.Background(), writeUsers(t, users),
		mapping.Mapping{}, connector.ImportOptions{ConnectionID: "conn_1"})
	require.NoError(t, err)
	return report
}

func TestImportLinksLocalIdentities(t *testing.T) {
	defer setFastPolling(t)()
	s := newLinkServer(t)
	report := importLinked(t, s, linkedUser())

	// The linked identity is a database user of the same job, its ID derived
	// from its account's. The one with no email can't be imported.
	require.Equal(t, [][]string{{"p1", "p1_linked_1"}}, s.submitted)
	require.Equal(t, []string{"link auth0|p1 p1_linked_1"}, s.calls)
	require.Equal(t, []string{"auth0|p1"}, report.Succeeded)
	require.Equal(t, map[string]string{"auth0|p1": "auth0|p1"}, report.TargetIDs)
	require.Len(t, report.Failed, 1)
	require.Equal(t, "auth0|p1", report.Failed[0].SourceID)
	require.Equal(t, auth0.LinkFailedCode, report.Failed[0].Code)
	require.Contains(t, report.Failed[0].Message, "linked identity 2")
	require.Equal(t, []connector.PendingLink{{SourceID: "auth0|p1", Provider: "google-oauth2", Subject: "42"}}, report.PendingLinks)

	// A second run finds the users there, and the link made.
	s.jobErrors = []map[string]any{
		{"user": map[string]string{"user_id": "p1"}, "errors": []map[string]string{{"code": auth0.DuplicatedUserCode}}},
		{"user": map[string]string{"user_id": "p1_linked_1"}, "errors": []map[string]string{{"code": auth0.DuplicatedUserCode}}},
	}
	report = importLinked(t, s, linkedUser())
	require.Len(t, s.calls, 1, "already linked")
	require.Len(t, report.Failed, 2, "the account's own conflict, and the identity with no email")
}

func TestRollbackUnlinksAndDeletes(t *testing.T) {
	defer setFastPolling(t)()
	s := newLinkServer(t)
	s.linked["auth0|p1"] = []string{"p1_linked_1"}
	c := auth0.New(auth0.NewClient(s.URL, "tok"))
	report, err := c.DeleteUsers(context.Background(), []connector.DeleteRequest{{User: linkedUser()}}, false)
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Equal(t, []connector.DeletedUser{{SourceID: "auth0|p1", TargetID: "auth0|p1"}}, report.Deleted)
	require.Equal(t, []string{
		"unlink auth0|p1 p1_linked_1", "delete auth0|p1_linked_1",
		"unlink auth0|p1 p1_linked_2", "delete auth0|p1_linked_2",
		"delete auth0|p1",
	}, s.calls)

	s.calls = nil
	_, err = c.DeleteUsers(context.Background(), []connector.DeleteRequest{{User: linkedUser()}}, true)
	require.NoError(t, err)
	require.Empty(t, s.calls)
}

// reconcileContext has Verify look users up by their target IDs.
func reconcileContext(t *testing.T, targetIDs map[string]string) context.Context {
	t.Helper()
	return reconcile.WithOptions(context.Background(), reconcile.Options{
		TargetIDs: targetIDs,
		Mapping:   mapping.Mapping{Strategies: map[string]mapping.StrategyRef{strategy.VerifyLookup: {Strategy: strategy.LookupTargetID}}},
	})
}

func TestVerifyChecksLinkedIdentities(t *testing.T) {
	s := newLinkServer(t)
	u := linkedUser()
	u.LinkedIdentities = u.LinkedIdentities[1:2]
	u.Profile = cmf.Profile{GivenName: "Test"}
	verify := func() connector.DiffReport {
		report, err := auth0.New(auth0.NewClient(s.URL, "tok")).Verify(
			reconcileContext(t, map[string]string{u.SourceID: "auth0|p1"}), writeUsers(t, []cmf.User{u}))
		require.NoError(t, err)
		return report
	}
	require.Equal(t, []connector.DriftEntry{{SourceID: u.SourceID, Fields: []string{"linked_identities"}}}, verify().AttributeDrift)
	s.linked["auth0|p1"] = []string{"p1_linked_1"}
	require.Empty(t, verify().AttributeDrift)
}

func TestValidateLinkedIdentities(t *testing.T) {
	c := auth0.New(nil)
	u := linkedUser()
	problems := c.ValidateUser(u)
	require.Len(t, problems, 1)
	require.Equal(t, "linked_identities.emails", problems[0].Field)
	require.Contains(t, problems[0].Rule, "linked identity 2")

	u.LinkedIdentities[1].Password.Algorithm = "crypt"
	found := validate.CheckUser(u, c.Capabilities())
	require.Len(t, found, 1)
	require.Equal(t, "linked_identities.password.algorithm", found[0].Field)
}
