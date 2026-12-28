package scim_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/scim"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/cassette"
	"gopkg.in/dnaeon/go-vcr.v4/pkg/recorder"
)

// The address and token of .docker/scimply, which the cassette was recorded
// against.
const (
	recordedURL   = "http://127.0.0.1:18080/scim/v2"
	recordedToken = "iamigrate-scim-token"
)

func cmfReader(t *testing.T, users ...cmf.User) *cmf.Reader {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	for _, u := range users {
		require.NoError(t, w.WriteUser(u))
	}
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	return r
}

// roundTrip imports two users with their organization and role, checks them
// with diff, imports them again with upsert, and exports them back.
func roundTrip(t *testing.T, client *scim.Client, prefix string) {
	t.Helper()
	ctx := context.Background()
	exported := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	user := func(name string) cmf.User {
		return cmf.User{
			CMFVersion: cmf.Version, SourceID: prefix + name, Username: prefix + name,
			Emails:     []cmf.Contact{{Value: prefix + name + "@example.com", Primary: true}},
			Profile:    cmf.Profile{GivenName: name, FamilyName: "Test", Name: name + " Test"},
			Provenance: cmf.Provenance{SourceConnector: "test", ExportedAt: exported},
		}
	}
	ada := user("ada")
	ada.Phones = []cmf.Contact{{Value: "+12025550142", Primary: true}}
	ada.Password = &cmf.Password{Algorithm: cmf.AlgBcrypt, Hash: cmf.HashValue{Value: "h", Encoding: cmf.EncodingUTF8}, Portable: true}
	ada.AppMetadata = map[string]any{"department": "R&D", "plan": "pro"}
	ada.Memberships = []cmf.Membership{{Organization: prefix + "acme"}}
	ada.GlobalRoles = []string{prefix + "admin"}
	bob := user("bob")
	bob.Blocked = true
	bob.Memberships = []cmf.Membership{{Organization: prefix + "acme"}}

	c := scim.New(client)
	opts := connector.ImportOptions{
		Organizations: []cmf.Organization{{SourceID: prefix + "acme", Name: prefix + "acme"}},
		Roles:         []cmf.Role{{SourceID: prefix + "admin", Name: prefix + "admin"}},
	}
	report, err := c.Import(ctx, cmfReader(t, ada, bob), mapping.Mapping{}, opts)
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Len(t, report.Succeeded, 2)
	require.Equal(t, []string{ada.SourceID}, report.RequiresPasswordReset)

	diff, err := c.Verify(ctx, cmfReader(t, ada, bob))
	require.NoError(t, err)
	require.Empty(t, diff.MissingInTarget)
	require.Empty(t, diff.AttributeDrift)

	// Without upsert the users are conflicts; with it they are replaced, and
	// the groups reused.
	again, err := c.Import(ctx, cmfReader(t, ada), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Len(t, again.Failed, 1)
	require.True(t, c.IsConflict(again.Failed[0]), "%+v", again.Failed[0])
	again, err = c.Import(ctx, cmfReader(t, ada, bob), mapping.Mapping{}, connector.ImportOptions{Upsert: true, Organizations: opts.Organizations, Roles: opts.Roles})
	require.NoError(t, err)
	require.Empty(t, again.Failed)
	require.Equal(t, report.OrgIDMap, again.OrgIDMap)

	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	_, err = c.Export(ctx, w, scim.ExportOptions{GroupsAs: scim.GroupsAsOrganizations})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	users := map[string]cmf.User{}
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		users[u.Username] = u
	}
	got := users[prefix+"ada"]
	require.Equal(t, report.TargetIDs[ada.SourceID], got.SourceID)
	require.Equal(t, ada.Emails, got.Emails)
	require.Equal(t, ada.Phones, got.Phones)
	require.Equal(t, ada.Profile, got.Profile)
	require.False(t, got.Blocked)
	require.Equal(t, "R&D", got.AppMetadata["department"])
	require.Equal(t, ada.SourceID, got.AppMetadata["external_id"])
	require.True(t, users[prefix+"bob"].Blocked)

	orgs := map[string]string{}
	for _, o := range c.Directory().Organizations {
		orgs[o.SourceID] = o.Name
	}
	var names []string
	for _, m := range got.Memberships {
		names = append(names, orgs[m.Organization])
	}
	require.ElementsMatch(t, []string{prefix + "acme", prefix + "admin"}, names, "organizations and roles are groups alike")
}

// TestRoundTripCassette replays the round trip recorded against scimply.
// Record it again, on an empty server, with SCIM_RECORD=1.
func TestRoundTripCassette(t *testing.T) {
	mode := recorder.ModeReplayOnly
	if os.Getenv("SCIM_RECORD") != "" {
		mode = recorder.ModeRecordOnly
	}
	rec, err := recorder.New("testdata/roundtrip",
		recorder.WithMode(mode),
		recorder.WithSkipRequestLatency(true),
		// The default matcher compares headers and bodies too, so a changed
		// request fails the replay. The token is the one header not saved.
		recorder.WithMatcher(cassette.NewDefaultMatcher(cassette.WithIgnoreAuthorization())),
		recorder.WithHook(func(i *cassette.Interaction) error {
			delete(i.Request.Headers, "Authorization")
			return nil
		}, recorder.BeforeSaveHook),
	)
	require.NoError(t, err)
	defer func() { require.NoError(t, rec.Stop()) }()

	client := scim.NewClient(recordedURL, recordedToken)
	client.HTTP.Transport = bearer{token: recordedToken, next: rec}
	roundTrip(t, client, "rec-")
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(req)
}

func TestLiveSCIM(t *testing.T) {
	url, token := os.Getenv("SCIM_URL"), os.Getenv("SCIM_TOKEN")
	if url == "" || token == "" {
		t.Skip("skipping live SCIM test: SCIM_URL/SCIM_TOKEN not set")
	}
	roundTrip(t, scim.NewClient(url, token), fmt.Sprintf("live%d-", time.Now().UnixNano()))
}

func TestExportNeedsGroupsAs(t *testing.T) {
	_, err := scim.New(scim.NewClient("http://127.0.0.1:1", "t")).Export(context.Background(), cmf.NewPlainWriter(io.Discard), scim.ExportOptions{})
	require.ErrorContains(t, err, "say what groups become")
}

// A rate limited request is retried after the time the provider asks, and a
// token is fetched with the client's credentials.
func TestClientCredentialsAndRateLimit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fetched", "token_type": "Bearer", "expires_in": 3600})
			return
		}
		require.Equal(t, "Bearer fetched", r.Header.Get("Authorization"))
		if calls++; calls == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/Groups") {
			_, _ = w.Write([]byte(`{"totalResults":0,"Resources":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":1,"Resources":[{"id":"1","userName":"ada@example.com","preferredLanguage":"fr","urn:example:2.0:User":{"badge":"7"}}]}`))
	}))
	defer srv.Close()
	client := scim.NewClientCredentialsClient(srv.URL, srv.URL+"/token", "id", "secret", []string{"scim"})
	client.Retry.Initial = time.Millisecond

	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	_, err := scim.New(client).Export(context.Background(), w, scim.ExportOptions{GroupsAs: scim.GroupsAsRoles})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	u, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, "ada@example.com", u.Emails[0].Value)
	require.Empty(t, u.Username, "the userName is the email")
	require.Equal(t, "fr", u.Profile.Locale)
	require.Equal(t, map[string]any{"urn:example:2.0:User": map[string]any{"badge": "7"}}, u.AppMetadata)
}
