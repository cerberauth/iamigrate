package keycloak_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// The IDs in testdata/realm-orgs.json, a `kc.sh export` realm file.
const (
	janeID      = "2783b39e-c03f-4d6f-a68b-a8073e0497a1"
	johnID      = "5e822914-d6ac-4d1e-8544-ac49ccf75b35"
	adminRole   = "9023c282-1635-4434-b319-adcb187b1a69"
	editorRole  = "df63ab2c-ba8f-45a4-8ccc-a95ea7347838"
	acmeOrg     = "09e6b4b3-b8e8-4d09-bb98-46b40ecd5070"
	staffGroup  = "edd3cc76-491f-4c99-9db8-7f080c8528d2"
	realmExport = "testdata/realm-orgs.json"
)

func exportOrgs(t *testing.T, opts keycloak.ExportOptions) (map[string]cmf.User, *connector.Directory, []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	c := keycloak.New(nil)
	_, err := c.Export(context.Background(), w, opts)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	r, err := cmf.NewReader(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	defer r.Close()
	users := map[string]cmf.User{}
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			return users, c.Directory(), buf.Bytes()
		}
		require.NoError(t, err)
		users[u.SourceID] = u
	}
}

func TestExportOrganizations(t *testing.T) {
	users, dir, _ := exportOrgs(t, keycloak.ExportOptions{Path: realmExport, Organizations: true})

	require.Equal(t, []cmf.Role{{SourceID: adminRole, Name: "admin", Description: "Admins"}}, dir.Roles, "built-in roles are left out")
	require.Equal(t, []cmf.Organization{{
		SourceID: acmeOrg, Name: "acme", DisplayName: "Acme Corp",
		Metadata: map[string]any{"plan": "pro", "domains": []string{"acme.test"}},
	}}, dir.Organizations)

	// jane has admin both herself and through /staff.
	require.Equal(t, []string{adminRole}, users[janeID].GlobalRoles)
	require.Equal(t, []cmf.Membership{{Organization: acmeOrg}}, users[janeID].Memberships)
	require.Equal(t, []string{adminRole}, users[johnID].GlobalRoles)
	require.Empty(t, users[johnID].Memberships)
}

func TestExportGroupsAsOrganizationsAndClientRoles(t *testing.T) {
	users, dir, _ := exportOrgs(t, keycloak.ExportOptions{
		Path: realmExport, Organizations: true, GroupsAsOrganizations: true, ClientRoles: true,
	})

	require.Equal(t, []cmf.Role{
		{SourceID: adminRole, Name: "admin", Description: "Admins"},
		{SourceID: editorRole, Name: "app:editor"},
	}, dir.Roles)
	require.Equal(t, []cmf.Organization{{SourceID: staffGroup, Name: "staff", DisplayName: "staff", Metadata: map[string]any{"tier": "gold"}}}, dir.Organizations)

	want := []cmf.Membership{{Organization: staffGroup, Roles: []string{adminRole}}}
	require.Equal(t, want, users[janeID].Memberships, "a subgroup's member is its top-level group's")
	require.Equal(t, []string{adminRole, editorRole}, users[janeID].GlobalRoles)
	require.Equal(t, want, users[johnID].Memberships)
	require.Empty(t, users[johnID].GlobalRoles)
}

func TestExportWithoutOrganizations(t *testing.T) {
	users, dir, _ := exportOrgs(t, keycloak.ExportOptions{Path: realmExport})
	require.Nil(t, dir)
	require.Empty(t, users[janeID].GlobalRoles)
	require.Empty(t, users[janeID].Memberships)
}

// The round trip: what a realm export gives, imported into a target with
// organizations and roles.
func TestExportedOrganizationsImport(t *testing.T) {
	_, dir, users := exportOrgs(t, keycloak.ExportOptions{Path: realmExport, Organizations: true})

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
		case path == "/roles" || path == "/organizations":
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

	r, err := cmf.NewReader(bytes.NewReader(users))
	require.NoError(t, err)
	defer r.Close()
	report, err := auth0.New(auth0.NewClient(srv.URL, "tok")).Import(context.Background(), r, mapping.Mapping{},
		connector.ImportOptions{ConnectionID: "con_1", Roles: dir.Roles, Organizations: dir.Organizations})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.ElementsMatch(t, []string{
		"/roles admin", "/organizations acme",
		"/users/auth0%7C" + janeID + "/roles", "/users/auth0%7C" + johnID + "/roles",
		"/organizations/id_acme/members",
	}, calls, strings.Join(calls, "\n"))
}
