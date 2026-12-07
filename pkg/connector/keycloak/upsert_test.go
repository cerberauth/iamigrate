package keycloak_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// realmStub is a Keycloak realm with one user, which a create for its
// username answers 409 for.
type realmStub struct {
	*httptest.Server
	mu          sync.Mutex
	existing    map[string]any
	credentials []any
	puts        []map[string]any
	imports     []map[string]any
}

func newRealmStub(t *testing.T, existing map[string]any, credentials []any) *realmStub {
	s := &realmStub{existing: existing, credentials: credentials}
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/master/protocol/openid-connect/token", tokenHandler(t))
	mux.HandleFunc("/admin/realms/acme/users", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			q := r.URL.Query()
			if q.Get("username") == "ada" || q.Get("email") == "ada@example.com" {
				_ = json.NewEncoder(w).Encode([]any{map[string]any{"id": s.existing["id"]}})
				return
			}
			_, _ = w.Write([]byte("[]"))
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["username"] == "ada" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"errorMessage":"User exists with same username"}`))
				return
			}
			w.Header().Set("Location", "/admin/realms/acme/users/new-id")
			w.WriteHeader(http.StatusCreated)
		}
	})
	mux.HandleFunc("/admin/realms/acme/users/kc-1", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(s.existing)
		case http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			s.puts = append(s.puts, body)
			w.WriteHeader(http.StatusNoContent)
		}
	})
	mux.HandleFunc("/admin/realms/acme/users/kc-1/credentials", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.credentials)
	})
	mux.HandleFunc("/admin/realms/acme/partialImport", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		s.imports = append(s.imports, body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"overwritten":1,"added":0,"skipped":0}`))
	})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func existingAda() map[string]any {
	return map[string]any{
		"id": "kc-1", "username": "ada", "email": "ada@example.com", "emailVerified": false,
		"firstName": "Old", "lastName": "Name", "enabled": false,
		"attributes":  map[string]any{"plan": []any{"free"}, "keep": []any{"me"}},
		"credentials": []any{map[string]any{"type": "password"}},
	}
}

func ada(t *testing.T) cmf.User {
	u := pbkdf2User(t, "ada")
	u.Username = "ada"
	u.Emails = []cmf.Contact{{Value: "ada@example.com", Verified: true, Primary: true}}
	u.Profile = cmf.Profile{GivenName: "Ada"}
	u.UserMetadata = map[string]any{"plan": "pro"}
	return u
}

func importAda(t *testing.T, s *realmStub, opts connector.ImportOptions) connector.ImportReport {
	t.Helper()
	report, err := keycloak.New(newTestClient(s.URL)).Import(context.Background(), writeUsers(t, []cmf.User{ada(t)}), mapping.Mapping{}, opts)
	require.NoError(t, err)
	return report
}

func TestUpsertOverwritesTheUserThroughPartialImportKeepingItsID(t *testing.T) {
	s := newRealmStub(t, existingAda(), []any{map[string]any{"type": "password"}})
	report := importAda(t, s, connector.ImportOptions{Upsert: true})
	require.Equal(t, []string{"ada"}, report.Upserted)
	require.Equal(t, []string{"ada"}, report.Succeeded)
	require.Equal(t, "kc-1", report.TargetIDs["ada"])
	require.Empty(t, s.puts)

	require.Len(t, s.imports, 1)
	require.Equal(t, "OVERWRITE", s.imports[0]["ifResourceExists"])
	u := s.imports[0]["users"].([]any)[0].(map[string]any)
	require.Equal(t, "kc-1", u["id"])
	require.Equal(t, "Ada", u["firstName"])
	require.Len(t, u["credentials"], 1, "the incoming password replaces the user's")
}

func TestMergeUpdatesTheProfileAndKeepsTheUsersCredentials(t *testing.T) {
	s := newRealmStub(t, existingAda(), []any{map[string]any{"type": "password"}})
	report := importAda(t, s, connector.ImportOptions{Merge: true})
	require.Equal(t, []string{"ada"}, report.Merged)
	require.Equal(t, []string{"ada"}, report.Succeeded)
	require.Empty(t, s.imports, "the user has credentials: no overwrite, which would drop them")

	require.Len(t, s.puts, 1)
	put := s.puts[0]
	require.Equal(t, "Ada", put["firstName"], "the incoming name wins")
	require.Equal(t, "Name", put["lastName"], "what the incoming user doesn't say stays")
	require.Equal(t, true, put["enabled"], "enabled is the incoming one")
	require.Equal(t, true, put["emailVerified"])
	require.Equal(t, map[string]any{"plan": []any{"pro"}, "keep": []any{"me"}}, put["attributes"], "attributes are laid over: a key the incoming user sets replaces that key")
	require.NotContains(t, put, "credentials")
}

func TestMergeSetsTheIncomingCredentialsOnAUserWithNone(t *testing.T) {
	ex := existingAda()
	delete(ex, "credentials")
	s := newRealmStub(t, ex, []any{})
	report := importAda(t, s, connector.ImportOptions{Merge: true})
	require.Equal(t, []string{"ada"}, report.Merged)
	require.Empty(t, s.puts)
	require.Len(t, s.imports, 1, "an overwrite loses nothing: there were no credentials")
	u := s.imports[0]["users"].([]any)[0].(map[string]any)
	require.Equal(t, "kc-1", u["id"])
	require.Equal(t, "Name", u["lastName"], "merged with what the user had")
	require.Len(t, u["credentials"], 1)
}

func TestWithoutUpsertAConflictStillFails(t *testing.T) {
	s := newRealmStub(t, existingAda(), nil)
	report := importAda(t, s, connector.ImportOptions{})
	require.Len(t, report.Failed, 1)
	require.Equal(t, keycloak.UserExistsCode, report.Failed[0].Code)
	require.Empty(t, s.puts)
	require.Empty(t, s.imports)
}

func TestExistingShowsTheUserWithoutItsCredentials(t *testing.T) {
	s := newRealmStub(t, existingAda(), nil)
	ex, found, err := keycloak.New(newTestClient(s.URL)).Existing(context.Background(), ada(t))
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "kc-1", ex.ID)
	require.Equal(t, "Old", ex.Record["firstName"])
	require.NotContains(t, ex.Record, "credentials")

	other := pbkdf2User(t, "nobody")
	_, found, err = keycloak.New(newTestClient(s.URL)).Existing(context.Background(), other)
	require.NoError(t, err)
	require.False(t, found)
}

func TestCapabilitiesSayKeycloakCanUpdateAndMerge(t *testing.T) {
	c := keycloak.New(nil).Capabilities()
	require.True(t, c.SupportsUpsert)
	require.True(t, c.SupportsMerge)
}
