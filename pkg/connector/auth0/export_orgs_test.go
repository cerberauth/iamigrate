package auth0_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// orgExportServer is newExportServer with the tenant's roles, organizations
// and members, each list in two pages. The first call is rate limited.
func orgExportServer(t *testing.T) *exportServer {
	t.Helper()
	s := newExportServer(t, exportResult, false, "completed")
	pages := map[string]string{
		"/roles?page=0":                        `{"roles":[{"id":"rol_1","name":"admin","description":"Admins"}],"total":2}`,
		"/roles?page=1":                        `{"roles":[{"id":"rol_2","name":"billing"}],"total":2}`,
		"/organizations":                       `{"organizations":[{"id":"org_1","name":"acme","display_name":"Acme","metadata":{"tier":"gold"}}],"next":"n1"}`,
		"/organizations?from=n1":               `{"organizations":[{"id":"org_2","name":"globex"}]}`,
		"/roles/rol_1/users":                   `{"users":[{"user_id":"auth0|1"}],"next":"u1"}`,
		"/roles/rol_1/users?from=u1":           `{"users":[{"user_id":"sms|3"}]}`,
		"/roles/rol_2/users":                   `{"users":[]}`,
		"/organizations/org_1/members":         `{"members":[{"user_id":"auth0|1","roles":[{"id":"rol_2"},{"id":"rol_1"}]}],"next":"m1"}`,
		"/organizations/org_1/members?from=m1": `{"members":[{"user_id":"google-oauth2|2"}]}`,
		"/organizations/org_2/members":         `{"members":[{"user_id":"auth0|1","roles":[]}]}`,
	}
	orig := s.Config.Handler
	var mu sync.Mutex
	limited := false
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/roles") && !strings.HasPrefix(r.URL.Path, "/organizations") {
			orig.ServeHTTP(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !limited {
			limited = true
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		key := r.URL.Path
		if from := r.URL.Query().Get("from"); from != "" {
			key += "?from=" + from
		}
		if page := r.URL.Query().Get("page"); page != "" {
			key += "?page=" + page
		}
		body, ok := pages[key]
		if !ok {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	})
	return s
}

func TestExportOrganizations(t *testing.T) {
	defer auth0.SetPollIntervalsForTest(time.Millisecond, 5*time.Millisecond)()
	s := orgExportServer(t)
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	c := auth0.New(auth0.NewClient(s.URL, "tok"))
	_, err := c.Export(context.Background(), w, auth0.ExportOptions{Organizations: true})
	require.NoError(t, err)
	require.NoError(t, w.Close())

	d := c.Directory()
	require.Equal(t, []cmf.Role{{SourceID: "rol_1", Name: "admin", Description: "Admins"}, {SourceID: "rol_2", Name: "billing"}}, d.Roles)
	require.Equal(t, []cmf.Organization{
		{SourceID: "org_1", Name: "acme", DisplayName: "Acme", Metadata: map[string]any{"tier": "gold"}},
		{SourceID: "org_2", Name: "globex"},
	}, d.Organizations)

	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	var users []cmf.User
	for {
		u, err := r.ReadUser()
		if err != nil {
			break
		}
		users = append(users, u)
	}
	require.Len(t, users, 3)
	require.Equal(t, []string{"rol_1"}, users[0].GlobalRoles)
	require.Equal(t, []cmf.Membership{{Organization: "org_1", Roles: []string{"rol_1", "rol_2"}}, {Organization: "org_2"}}, users[0].Memberships)
	require.Equal(t, []cmf.Membership{{Organization: "org_1"}}, users[1].Memberships)
	require.Equal(t, []string{"rol_1"}, users[2].GlobalRoles)

	// The round trip: what was exported, imported into another tenant.
	imported := importDirectory(t, users, *d)
	require.ElementsMatch(t, []string{
		"POST /roles admin", "POST /roles billing",
		"POST /organizations acme", "POST /organizations globex",
		"POST /users/auth0%7C1/roles", // sms|3 has no email, so Auth0 can't import them
		"POST /organizations/id_acme/members", "POST /organizations/id_acme/members",
		"POST /organizations/id_globex/members",
		"POST /organizations/id_acme/members/auth0%7C1/roles",
	}, imported)
}

// importDirectory imports users and d into a fake tenant, and returns the
// organization and role calls made.
func importDirectory(t *testing.T, users []cmf.User, d connector.Directory) []string {
	t.Helper()
	srv := newJobServer(t, nil)
	var mu sync.Mutex
	var calls []string
	orig := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.EscapedPath()
		if !strings.HasPrefix(path, "/roles") && !strings.HasPrefix(path, "/organizations") && !strings.HasPrefix(path, "/users/") {
			orig.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte("[]"))
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if path == "/roles" || path == "/organizations" {
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			calls = append(calls, r.Method+" "+path+" "+body.Name)
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "id_" + body.Name})
			return
		}
		calls = append(calls, r.Method+" "+path)
		w.WriteHeader(http.StatusNoContent)
	})
	_, err := auth0.New(auth0.NewClient(srv.URL, "tok")).Import(context.Background(), writeUsers(t, users),
		mapping.Mapping{}, connector.ImportOptions{ConnectionID: "con_1", Roles: d.Roles, Organizations: d.Organizations})
	require.NoError(t, err)
	mu.Lock()
	defer mu.Unlock()
	return calls
}
