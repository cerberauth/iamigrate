package cmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func generateFixture(t *testing.T, out string, extra ...string) {
	t.Helper()
	args := append([]string{"testdata", "generate", "--count", "5", "--hash", "bcrypt:cost=4", "--out", out}, extra...)
	_, _, err := runRootCmd(t, args...)
	require.NoError(t, err)
}

func TestExportManifestRecordsChecksumsAndValidateChecksThem(t *testing.T) {
	dir := t.TempDir()
	generateFixture(t, dir)

	var m struct{ Files map[string]string }
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &m))
	require.Contains(t, m.Files, "users.cmf.jsonl.gz")
	assert.Len(t, m.Files["users.cmf.jsonl.gz"], 64)

	users := filepath.Join(dir, "users.cmf.jsonl.gz")
	_, _, err = runRootCmd(t, "validate", "--target", "kratos", "--in", users)
	require.NoError(t, err)

	// A file changed since the export is refused before anything is read.
	require.NoError(t, os.WriteFile(users, []byte("tampered"), 0o600))
	_, _, err = runRootCmd(t, "validate", "--target", "kratos", "--in", users)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SHA-256")
}

func TestPathsAcceptFileURIsAndGlobs(t *testing.T) {
	base := t.TempDir()
	// Two exports with different seeds stand for the parts of a split one.
	for i, seed := range []string{"1", "2"} {
		part := filepath.Join(base, "part"+seed)
		generateFixture(t, part, "--no-gzip", "--seed", seed)
		b, err := os.ReadFile(filepath.Join(part, "users.cmf.jsonl"))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(base, "users-0"+string(rune('1'+i))+".cmf.jsonl"), b, 0o600))
	}

	stdout, _, err := runRootCmd(t, "validate", "--target", "kratos", "--in", "file://"+filepath.ToSlash(base)+"/users-*.cmf.jsonl")
	require.NoError(t, err)
	assert.Contains(t, stdout, "checked 10 users")

	_, _, err = runRootCmd(t, "validate", "--target", "kratos", "--in", filepath.Join(base, "missing-*.jsonl"))
	require.Error(t, err)
}

func TestUnknownSchemeAndURICredentialsAreRefused(t *testing.T) {
	_, _, err := runRootCmd(t, "validate", "--target", "kratos", "--in", "ftp://host/users.cmf.jsonl.gz")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registered")

	_, _, err = runRootCmd(t, "validate", "--target", "kratos", "--in", "https://u:p@example.com/users.cmf.jsonl.gz")
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "password"))
}

// An export that fails, or that export.after vetoes, leaves no users file
// (and no partial one) behind.
func TestFailedOrVetoedExportLeavesNoUsersFile(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.csv")
	require.NoError(t, os.WriteFile(in, []byte("email\njane@example.com\n"), 0o600))

	assertNoUsers := func(t *testing.T, out string) {
		t.Helper()
		entries, _ := os.ReadDir(out)
		for _, e := range entries {
			assert.False(t, strings.HasPrefix(e.Name(), "users.") || strings.HasPrefix(e.Name(), ".users."), "left behind: %s", e.Name())
		}
	}

	t.Run("vetoed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"allow": false}`)
		}))
		defer srv.Close()
		t.Setenv("CMD_HOOK_SECRET", "s")
		hooksPath := filepath.Join(dir, "hooks.yaml")
		require.NoError(t, os.WriteFile(hooksPath, []byte("version: 1\nhandlers: {rx: {webhook: {url: '"+srv.URL+"', secret_env: CMD_HOOK_SECRET}}}\nevents: {export.after: {handler: rx}}\n"), 0o600))

		out := filepath.Join(dir, "vetoed")
		_, _, err := runRootCmd(t, "export", "--source", "flatfile", "--in", in, "--out", out, "--hooks", hooksPath)
		require.ErrorContains(t, err, "export.after")
		assertNoUsers(t, out)
	})

	t.Run("failed", func(t *testing.T) {
		out := filepath.Join(dir, "failed")
		_, _, err := runRootCmd(t, "export", "--source", "flatfile", "--in", filepath.Join(dir, "missing-*.csv"), "--out", out)
		require.ErrorContains(t, err, "no file matches")
		assertNoUsers(t, out)
	})
}
