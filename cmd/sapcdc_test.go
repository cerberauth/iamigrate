package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/sapcdc"
	"github.com/stretchr/testify/require"
)

// cdcSite answers the requests to a site of the eu1 data center, in place of
// the network. It keeps the UIDs imported.
type cdcSite struct {
	t        *testing.T
	accounts map[string]bool
	queries  []string
}

func newCDCSite(t *testing.T) *cdcSite {
	t.Helper()
	s := &cdcSite{t: t, accounts: map[string]bool{}}
	network := http.DefaultTransport
	http.DefaultTransport = s
	t.Cleanup(func() { http.DefaultTransport = network })
	t.Setenv("SAP_CDC_API_KEY", "api")
	t.Setenv("SAP_CDC_DATA_CENTER", "eu1")
	t.Setenv("SAP_CDC_USER_KEY", "user")
	t.Setenv("SAP_CDC_SECRET", "c2VjcmV0")
	return s
}

func (s *cdcSite) RoundTrip(r *http.Request) (*http.Response, error) {
	require.Equal(s.t, "accounts.eu1.gigya.com", r.URL.Host)
	require.NoError(s.t, r.ParseForm())
	uid := r.PostForm.Get("uid") + r.PostForm.Get("UID")
	answer := map[string]any{"errorCode": 0, "UID": uid}
	switch r.URL.Path {
	case "/accounts.search":
		s.queries = append(s.queries, r.PostForm.Get("query"))
		answer["results"] = []any{map[string]any{"UID": "u1", "loginIDs": map[string]any{"username": "ada"}, "profile": map[string]any{"gender": "f"}}}
	case "/accounts.importFullAccount":
		s.accounts[uid] = true
	case "/accounts.getAccountInfo":
		if !s.accounts[uid] {
			answer = map[string]any{"errorCode": 403005, "errorMessage": "Unknown user"}
		}
	case "/accounts.deleteAccount":
		delete(s.accounts, uid)
	default:
		s.t.Errorf("unexpected call %s", r.URL.Path)
	}
	b, err := json.Marshal(answer)
	require.NoError(s.t, err)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(b))), Request: r}, nil
}

func TestSAPCDCExportImportDiffAndRollback(t *testing.T) {
	site := newCDCSite(t)
	out := t.TempDir()
	_, stderr, err := runRootCmd(t, "export", "--source", "sap-cdc", "--query", "created > 1", "--limit", "5", "--out", out)
	require.NoError(t, err)
	require.Contains(t, stderr, "1 users are exported without a password")
	require.Len(t, site.queries, 1)
	require.Contains(t, site.queries[0], "WHERE created > 1 LIMIT 5")
	scaffold, err := os.ReadFile(filepath.Join(out, "mapping.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(scaffold), "user_metadata.gender")

	in := filepath.Join(out, "users.cmf.jsonl.gz")
	_, _, err = runRootCmd(t, "validate", "--target", "sap-cdc", "--in", in)
	require.NoError(t, err)
	_, _, err = runRootCmd(t, "import", "sap-cdc", "--in", in)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"u1": true}, site.accounts)
	_, _, err = runRootCmd(t, "diff", "sap-cdc", "--in", in)
	require.NoError(t, err)
	_, _, err = runRootCmd(t, "rollback", "sap-cdc", "--in", in, "--report", filepath.Join(out, "import-report.json"), "--yes")
	require.NoError(t, err)
	require.Empty(t, site.accounts)
}

func TestSAPCDCFlagErrors(t *testing.T) {
	for _, args := range [][]string{
		{"export", "--source", "sap-cdc", "--out", t.TempDir()}, {"import", "sap-cdc", "--in", "x"},
		{"diff", "sap-cdc", "--in", "x"}, {"rollback", "sap-cdc", "--in", "x"},
	} {
		_, _, err := runRootCmd(t, args...)
		require.ErrorContains(t, err, "$SAP_CDC_SECRET) are required", args[0])
	}
	_, _, err := runRootCmd(t, "export", "--source", "kratos", "--api-key", "k", "--out", t.TempDir())
	require.ErrorContains(t, err, "only apply to --source sap-cdc")
}

func TestSAPCDCJobConnectors(t *testing.T) {
	newCDCSite(t)
	params := map[string]string{jobs.ParamSource: sapcdc.Name, jobs.ParamTarget: sapcdc.Name, paramQuery: "created > 1", paramExportLimit: "2"}
	src, opts, err := jobSource(&jobs.Job{Params: params})
	require.NoError(t, err)
	require.Equal(t, sapcdc.ExportOptions{Query: "created > 1", Limit: 2}, opts)
	m, err := src.Export(t.Context(), cmf.NewPlainWriter(io.Discard), opts)
	require.NoError(t, err)
	require.Equal(t, 1, m.RecordCount)
	target, err := jobTarget(&jobs.Job{Params: params})
	require.NoError(t, err)
	require.Equal(t, sapcdc.Name, target.Name())

	params[paramExportLimit] = "many"
	_, _, err = jobSource(&jobs.Job{Params: params})
	require.Error(t, err)
	t.Setenv("SAP_CDC_SECRET", "")
	_, err = jobTarget(&jobs.Job{Params: params})
	require.ErrorContains(t, err, "are required")
}
