package kratos_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// kratosStub is a Kratos Admin API with one identity, which a create for its
// email answers 409 for, and which PUT updates.
type kratosStub struct {
	*httptest.Server
	mu       sync.Mutex
	existing map[string]any
	puts     []map[string]any
	lookups  []string
}

func newKratosStub(t *testing.T, existing map[string]any) *kratosStub {
	s := &kratosStub{existing: existing}
	mux := http.NewServeMux()
	mux.HandleFunc("/admin/identities", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			ident := r.URL.Query().Get("credentials_identifier")
			s.lookups = append(s.lookups, ident)
			if ident == "ada@example.com" || ident == "ada" {
				_ = json.NewEncoder(w).Encode([]any{s.existing})
				return
			}
			_, _ = w.Write([]byte("[]"))
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["traits"].(map[string]any)["email"] == "ada@example.com" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":{"message":"conflict"}}`))
				return
			}
			body["id"] = "new-id"
			_ = json.NewEncoder(w).Encode(body)
		}
	})
	mux.HandleFunc("/admin/identities/", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		require.Equal(t, http.MethodPut, r.Method)
		require.Equal(t, "/admin/identities/"+s.existing["id"].(string), r.URL.Path)
		var body map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		s.puts = append(s.puts, body)
		body["id"] = s.existing["id"]
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func existingAda() map[string]any {
	return map[string]any{
		"id": "kid-1", "schema_id": "default", "state": "inactive",
		"traits":          map[string]any{"email": "ada@example.com", "name": "Ada", "keep": "me"},
		"metadata_public": map[string]any{"plan": "free", "prefs": map[string]any{"lang": "fr"}},
		"metadata_admin":  map[string]any{"crm": "42"},
		"credentials":     map[string]any{"password": map[string]any{"type": "password"}},
	}
}

func adaUser() cmf.User {
	u := bcryptUser("ada")
	u.Emails = []cmf.Contact{{Value: "ada@example.com", Verified: true, Primary: true}}
	u.UserMetadata = map[string]any{"plan": "pro", "prefs": map[string]any{"theme": "dark"}}
	return u
}

func importAda(t *testing.T, s *kratosStub, opts connector.ImportOptions) connector.ImportReport {
	t.Helper()
	report, err := kratos.New(kratos.NewClient(s.URL), "default").Import(context.Background(), writeUsers(t, []cmf.User{adaUser()}), mapping.Mapping{}, opts)
	require.NoError(t, err)
	return report
}

func TestUpsertReplacesTheExistingIdentityAndItsPassword(t *testing.T) {
	s := newKratosStub(t, existingAda())
	report := importAda(t, s, connector.ImportOptions{Upsert: true})
	require.Equal(t, []string{"ada"}, report.Succeeded)
	require.Equal(t, []string{"ada"}, report.Upserted)
	require.Empty(t, report.Merged)
	require.Empty(t, report.Failed)
	require.Equal(t, "kid-1", report.TargetIDs["ada"], "the identity that was updated")

	require.Len(t, s.puts, 1)
	put := s.puts[0]
	require.Equal(t, "active", put["state"], "the incoming state")
	require.NotContains(t, put["traits"], "name", "traits are replaced: what the incoming user lacks is gone")
	require.Equal(t, "ada@example.com", put["traits"].(map[string]any)["email"])
	require.Equal(t, map[string]any{"plan": "pro", "prefs": map[string]any{"theme": "dark"}}, put["metadata_public"])
	pw := put["credentials"].(map[string]any)["password"].(map[string]any)["config"].(map[string]any)
	require.True(t, strings.HasPrefix(pw["hashed_password"].(string), "$2"), "the incoming password hash is set")
	require.NotContains(t, put, "verifiable_addresses", "the Admin API's update ignores them")
}

func TestMergeKeepsWhatTheIncomingUserDoesntSayAndTheExistingPassword(t *testing.T) {
	s := newKratosStub(t, existingAda())
	report := importAda(t, s, connector.ImportOptions{Merge: true})
	require.Equal(t, []string{"ada"}, report.Merged)
	require.Empty(t, report.Upserted)
	require.Equal(t, []string{"ada"}, report.Succeeded)

	put := s.puts[0]
	require.Equal(t, map[string]any{"email": "ada@example.com", "name": "Ada", "keep": "me", "plan": "pro", "prefs": map[string]any{"theme": "dark"}}, put["traits"], "traits are deep-merged: the existing ones stay, user_metadata's keys are traits too")
	require.Equal(t, map[string]any{"plan": "pro", "prefs": map[string]any{"lang": "fr", "theme": "dark"}}, put["metadata_public"], "the incoming keys win, the others stay")
	require.Equal(t, map[string]any{"crm": "42"}, put["metadata_admin"], "metadata the incoming user has none of is kept")
	require.Equal(t, "active", put["state"], "the state is the incoming one")
	require.NotContains(t, put, "credentials", "the identity keeps the password it has")
}

func TestMergeFillsInAPasswordTheIdentityLacks(t *testing.T) {
	ex := existingAda()
	delete(ex, "credentials")
	s := newKratosStub(t, ex)
	importAda(t, s, connector.ImportOptions{Merge: true})
	require.Contains(t, s.puts[0], "credentials")
}

func TestWithoutUpsertAConflictStillFails(t *testing.T) {
	s := newKratosStub(t, existingAda())
	report := importAda(t, s, connector.ImportOptions{})
	require.Empty(t, report.Succeeded)
	require.Len(t, report.Failed, 1)
	require.Empty(t, s.puts)
}

func TestExistingShowsTheIdentityWithoutItsCredentials(t *testing.T) {
	s := newKratosStub(t, existingAda())
	ex, found, err := kratos.New(kratos.NewClient(s.URL), "default").Existing(context.Background(), adaUser())
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "kid-1", ex.ID)
	require.Equal(t, "inactive", ex.Record["state"])
	require.Equal(t, map[string]any{"email": "ada@example.com", "name": "Ada", "keep": "me"}, ex.Record["traits"])
	require.NotContains(t, ex.Record, "credentials")

	_, found, err = kratos.New(kratos.NewClient(s.URL), "default").Existing(context.Background(), bcryptUser("nobody"))
	require.NoError(t, err)
	require.False(t, found)
}

func TestCapabilitiesSayKratosCanUpdateAndMerge(t *testing.T) {
	c := (&kratos.Connector{}).Capabilities()
	require.True(t, c.SupportsUpsert)
	require.True(t, c.SupportsMerge)
}
