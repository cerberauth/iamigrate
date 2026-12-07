package keycloak_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/exportrecord/exportrecordtest"
	"github.com/stretchr/testify/require"
)

func TestExportRecordDropsAndReplacesUsersKeyedByID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "acme-realm.json")
	realm := `{"id": "acme", "realm": "acme", "users": [` + exportedUser + `,
	  {"id": "a4", "username": "load-test", "email": "lt@example.com", "enabled": true},
	  {"id": "a5", "username": "typo", "email": "typo@example", "enabled": true}]}`
	require.NoError(t, os.WriteFile(path, []byte(realm), 0o600))

	h := exportrecordtest.New(t, func(key string, rec map[string]any) map[string]any {
		switch key {
		case "a4":
			return exportrecordtest.Drop("load test account")
		case "a5":
			rec["email"] = "fixed@example.com"
			return exportrecordtest.Replace(rec)
		}
		return map[string]any{"action": "keep"}
	})

	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	manifest, err := keycloak.New(nil).Export(h.Context, w, keycloak.ExportOptions{Path: path, Mapping: h.Mapping})
	require.NoError(t, err)
	require.NoError(t, w.Close())

	require.ElementsMatch(t, []string{"a1", "a4", "a5"}, h.Keys(), "keyed by the user ID")
	require.Equal(t, "jane.doe", h.Record("a1")["username"])
	for _, k := range h.Keys() {
		require.NotContains(t, h.Record(k), "credentials", "password hashes and OTP secrets are not sent")
	}

	require.Equal(t, 2, manifest.RecordCount)
	require.Len(t, manifest.SkippedRecords, 1)
	require.Equal(t, "a4", manifest.SkippedRecords[0].SourceID)
	require.Equal(t, "load test account", manifest.SkippedRecords[0].Reason)

	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	u1, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, "a1", u1.SourceID)
	require.NotNil(t, u1.Password)
	require.Len(t, u1.MFAFactors, 2, "a kept user keeps its credentials")
	u5, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, "a5", u5.SourceID)
	require.Equal(t, "fixed@example.com", u5.Emails[0].Value)
}

func TestExportRecordChunksLargeRealmsAndKeepsEventIDsDistinct(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big-realm.json")
	var users bytes.Buffer
	for i := 0; i < 1200; i++ {
		if i > 0 {
			users.WriteString(",")
		}
		users.WriteString(`{"id":"u` + strconv.Itoa(i) + `","username":"user` + strconv.Itoa(i) + `","enabled":true}`)
	}
	require.NoError(t, os.WriteFile(path, []byte(`{"realm":"big","users":[`+users.String()+`]}`), 0o600))
	h := exportrecordtest.New(t, nil)
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	manifest, err := keycloak.New(nil).Export(h.Context, w, keycloak.ExportOptions{Path: path, Mapping: h.Mapping})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Equal(t, 1200, manifest.RecordCount)
	require.Len(t, h.Keys(), 1200)
	seen := map[string]bool{}
	for _, id := range h.EventIDs() {
		require.False(t, seen[id], "every batch of the export has its own event ID")
		seen[id] = true
	}
}
