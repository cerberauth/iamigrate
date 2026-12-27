package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/scim"
	"github.com/stretchr/testify/require"
)

// scimProvider keeps the users and groups created through it, and gives a
// token to the client "app".
func scimProvider(t *testing.T) string {
	t.Helper()
	var mu sync.Mutex
	resources := map[string][]map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		kind := strings.Split(r.URL.Path, "/")[1]
		switch r.Method {
		case http.MethodPost:
			var body map[string]any
			require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			for _, u := range resources[kind] {
				if body["userName"] != nil && u["userName"] == body["userName"] {
					w.WriteHeader(http.StatusConflict)
					return
				}
			}
			body["id"] = kind + strconv.Itoa(len(resources[kind]))
			resources[kind] = append(resources[kind], body)
			_ = json.NewEncoder(w).Encode(body)
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": len(resources[kind]), "Resources": resources[kind]})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestSCIMImportDiffAndExport(t *testing.T) {
	url := scimProvider(t)
	in := filepath.Join(t.TempDir(), "users.cmf.jsonl")
	require.NoError(t, os.WriteFile(in, []byte(`{"cmf_version":"1.1","source_id":"u1","username":"ada","emails":[{"value":"ada@example.com","primary":true}],"profile":{},"password":null,"provenance":{"source_connector":"t","exported_at":"2026-01-01T00:00:00Z"}}`+"\n"), 0o600))
	auth := []string{"--url", url, "--token", "tok"}

	stdout, _, err := runRootCmd(t, append([]string{"import", "scim", "--in", in}, auth...)...)
	require.NoError(t, err)
	require.Contains(t, stdout, "import-report.json")
	b, err := os.ReadFile(filepath.Join(filepath.Dir(in), "import-report.json"))
	require.NoError(t, err)
	var report connector.ImportReport
	require.NoError(t, json.Unmarshal(b, &report))
	require.Equal(t, map[string]string{"u1": "Users0"}, report.TargetIDs)

	_, _, err = runRootCmd(t, append([]string{"diff", "scim", "--in", in}, auth...)...)
	require.NoError(t, err)
	_, _, err = runRootCmd(t, "validate", "--target", "scim", "--in", in)
	require.NoError(t, err)

	// Exported with an OAuth client's credentials.
	out := t.TempDir()
	_, _, err = runRootCmd(t, "export", "--source", "scim", "--url", url, "--token-url", url+"/token", "--client-id", "app", "--client-secret", "s",
		"--scope", "users", "--groups-as", "none", "--out", out)
	require.NoError(t, err)
	r, err := cmf.OpenFile(t.Context(), filepath.Join(out, "users.cmf.jsonl.gz"))
	require.NoError(t, err)
	defer r.Close()
	u, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, "Users0", u.SourceID)
	require.Equal(t, "ada", u.Username)
}

func TestSCIMFlagErrors(t *testing.T) {
	export := func(args ...string) error {
		_, _, err := runRootCmd(t, append([]string{"export", "--out", t.TempDir()}, args...)...)
		return err
	}
	require.ErrorContains(t, export("--source", "scim"), "SCIM base URL")
	require.ErrorContains(t, export("--source", "scim", "--url", "https://p"), "--token-url, --client-id and --client-secret")
	require.ErrorContains(t, export("--source", "scim", "--url", "https://p", "--token", "tok"), "--groups-as is required")
	require.ErrorContains(t, export("--source", "kratos", "--token-url", "https://p"), "only apply to --source scim")
	require.ErrorContains(t, export("--source", "scim", "--url", "https://p", "--token", "tok", "--base-dn", "dc=x"), "only apply to --source ldap")
}

func TestSCIMJobConnectors(t *testing.T) {
	// A token that is a secret reference authorizes the requests.
	t.Setenv("IAMIGRATE_TEST_SCIM", "tok")
	t.Setenv("SCIM_TOKEN", "env://IAMIGRATE_TEST_SCIM")
	params := map[string]string{jobs.ParamSource: scim.Name, jobs.ParamTarget: scim.Name, paramURL: scimProvider(t), paramGroupsAs: scim.GroupsAsRoles}
	src, opts, err := jobSource(&jobs.Job{Params: params})
	require.NoError(t, err)
	require.Equal(t, scim.ExportOptions{GroupsAs: scim.GroupsAsRoles}, opts)
	_, err = src.Export(t.Context(), cmf.NewPlainWriter(&strings.Builder{}), opts)
	require.NoError(t, err)
	target, err := jobTarget(&jobs.Job{Params: params})
	require.NoError(t, err)
	require.Equal(t, scim.Name, target.Name())

	delete(params, paramGroupsAs)
	_, _, err = jobSource(&jobs.Job{Params: params})
	require.ErrorContains(t, err, "is required for source scim")
	delete(params, paramURL)
	_, err = jobTarget(&jobs.Job{Params: params})
	require.ErrorContains(t, err, "SCIM base URL")
}
