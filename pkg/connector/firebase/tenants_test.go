package firebase_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

func exportAll(t *testing.T, c *firebase.Connector, opts firebase.ExportOptions) ([]cmf.User, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	_, err := c.Export(context.Background(), w, opts)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	defer r.Close()
	var users []cmf.User
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			return users, buf.Bytes()
		}
		require.NoError(t, err)
		users = append(users, u)
	}
}

// tenantsServer is a project with one user of its own and two tenants, the
// first with a readable hash configuration, holding the same localId.
func tenantsServer(t *testing.T) *httptest.Server {
	t.Helper()
	bodies := map[string]string{
		"/v1/projects/p/accounts:batchGet":                  `{"users":[{"localId":"u1","email":"root@example.com"}]}`,
		"/v2/projects/p/tenants":                            `{"tenants":[{"name":"projects/p/tenants/acme-1","displayName":"Acme"}],"nextPageToken":"n"}`,
		"/v2/projects/p/tenants?n":                          `{"tenants":[{"name":"projects/p/tenants/globex-2","displayName":"globex"}]}`,
		"/v2/projects/p/tenants/acme-1":                     `{"name":"projects/p/tenants/acme-1","hashConfig":{"algorithm":"SCRYPT","signerKey":"c2lnbmVy","saltSeparator":"Bw==","rounds":8,"memoryCost":14}}`,
		"/v2/projects/p/tenants/globex-2":                   `{"name":"projects/p/tenants/globex-2"}`,
		"/v1/projects/p/tenants/acme-1/accounts:batchGet":   `{"users":[{"localId":"u1","email":"a@example.com","passwordHash":"aGFzaA==","salt":"c2FsdA=="}]}`,
		"/v1/projects/p/tenants/globex-2/accounts:batchGet": `{"users":[{"localId":"u1","email":"g@example.com","passwordHash":"aGFzaA==","salt":"c2FsdA=="},{"localId":"anon"}]}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if r.URL.Query().Get("pageToken") != "" {
			key += "?n"
		}
		body, ok := bodies[key]
		if !ok {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestExportTenants(t *testing.T) {
	client := firebase.NewClient("p", &firebase.Credentials{AccessToken: "tok"})
	client.BaseURL = tenantsServer(t).URL
	c := firebase.New(client)
	users, data := exportAll(t, c, firebase.ExportOptions{Organizations: true})

	require.Equal(t, []cmf.Organization{
		{SourceID: "acme-1", Name: "acme", DisplayName: "Acme"},
		{SourceID: "globex-2", Name: "globex", DisplayName: "globex"},
	}, c.Directory().Organizations)
	require.Len(t, users, 3)
	require.Equal(t, []string{"u1", "acme-1:u1", "globex-2:u1"}, []string{users[0].SourceID, users[1].SourceID, users[2].SourceID})
	require.Empty(t, users[0].Memberships)
	require.Equal(t, []cmf.Membership{{Organization: "acme-1"}}, users[1].Memberships)
	require.True(t, users[1].Password.Portable, "the tenant's own hash parameters")
	require.False(t, users[2].Password.Portable, "parameters the caller can't read")

	// The round trip into a target with organizations.
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path := r.URL.EscapedPath()
		switch {
		case path == "/jobs/users-imports":
			_, _ = w.Write([]byte(`{"id":"job_1","status":"pending"}`))
		case path == "/jobs/job_1":
			_, _ = w.Write([]byte(`{"id":"job_1","status":"completed"}`))
		case path == "/jobs/job_1/errors":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte("[]"))
		case path == "/organizations":
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			calls = append(calls, path+" "+body.Name)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "id_" + body.Name})
		default:
			calls = append(calls, path)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	r, err := cmf.NewReader(bytes.NewReader(data))
	require.NoError(t, err)
	defer r.Close()
	report, err := auth0.New(auth0.NewClient(srv.URL, "tok")).Import(context.Background(), r, mapping.Mapping{},
		connector.ImportOptions{ConnectionID: "con_1", Organizations: c.Directory().Organizations})
	require.NoError(t, err)
	require.Subset(t, calls, []string{"/organizations acme", "/organizations globex", "/organizations/id_globex/members"})
	// Auth0 can't verify Firebase's scrypt, so acme's user isn't imported.
	require.Len(t, report.Failed, 1)
	require.Equal(t, "acme-1:u1", report.Failed[0].SourceID)
}

func TestLiveFirebaseEmulatorExportTenants(t *testing.T) {
	host := os.Getenv("FIREBASE_AUTH_EMULATOR_HOST")
	if host == "" {
		t.Skip("skipping live Firebase emulator test: FIREBASE_AUTH_EMULATOR_HOST not set")
	}
	const project = "demo-tenants"
	post := func(path string, body any, out any) {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, "http://"+host+"/identitytoolkit.googleapis.com"+path, bytes.NewReader(b))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer owner")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Less(t, resp.StatusCode, 300, path)
		require.NoError(t, json.NewDecoder(resp.Body).Decode(out))
	}
	var created struct {
		Name string `json:"name"`
	}
	post("/v2/projects/"+project+"/tenants", map[string]any{"displayName": "acme", "allowPasswordSignup": true}, &created)
	tenantID := created.Name[len("projects/"+project+"/tenants/"):]
	var user struct {
		LocalID string `json:"localId"`
	}
	post("/v1/projects/"+project+"/tenants/"+tenantID+"/accounts", map[string]any{"email": "jane@example.com", "password": "Passw0rd!"}, &user)

	c := firebase.New(firebase.NewEmulatorClient(host, project))
	users, _ := exportAll(t, c, firebase.ExportOptions{Organizations: true})
	var found bool
	for _, u := range users {
		if u.SourceID == tenantID+":"+user.LocalID {
			found = true
			require.Equal(t, []cmf.Membership{{Organization: tenantID}}, u.Memberships)
		}
	}
	require.True(t, found, "%+v", users)
	require.Contains(t, c.Directory().Organizations, cmf.Organization{SourceID: tenantID, Name: "acme", DisplayName: "acme"})
}
