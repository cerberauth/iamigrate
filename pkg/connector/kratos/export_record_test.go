package kratos_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/exportrecord/exportrecordtest"
	"github.com/stretchr/testify/require"
)

const bcryptHash = "$2a$10$jSTQjfDV/IlpY/Ix05MjZu48Y8D0QpllULBdx0U40N/VqKqjN91dW"

func TestExportRecordDropsAndReplacesIdentitiesKeyedByID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		creds := map[string]any{"password": map[string]any{"config": map[string]any{"hashed_password": bcryptHash}}}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"id": "id-1", "traits": map[string]any{"email": "u1@example.com"}, "state": "active", "credentials": creds},
			{"id": "id-2", "traits": map[string]any{"email": "test@example.com"}, "state": "active"},
			{"id": "id-3", "traits": map[string]any{"email": "typo@example"}, "state": "active", "credentials": creds},
		})
	}))
	defer srv.Close()

	h := exportrecordtest.New(t, func(key string, rec map[string]any) map[string]any {
		switch key {
		case "id-2":
			return exportrecordtest.Drop("test identity")
		case "id-3":
			rec["traits"] = map[string]any{"email": "fixed@example.com"}
			return exportrecordtest.Replace(rec)
		}
		return map[string]any{"action": "keep"}
	})

	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	manifest, err := kratos.New(kratos.NewClient(srv.URL), "default").Export(h.Context, w, kratos.ExportOptions{Mapping: h.Mapping})
	require.NoError(t, err)
	require.NoError(t, w.Close())

	require.ElementsMatch(t, []string{"id-1", "id-2", "id-3"}, h.Keys(), "keyed by the identity ID")
	require.Equal(t, map[string]any{"email": "u1@example.com"}, h.Record("id-1")["traits"], "the identity as the Admin API returned it")
	for _, k := range h.Keys() {
		require.NotContains(t, h.Record(k), "credentials", "password hashes are not sent")
	}

	require.Equal(t, 2, manifest.RecordCount, "the manifest counts what is written")
	require.Len(t, manifest.SkippedRecords, 1)
	require.Equal(t, "id-2", manifest.SkippedRecords[0].SourceID)
	require.Equal(t, "test identity", manifest.SkippedRecords[0].Reason)

	r, err := cmf.NewReader(&buf)
	require.NoError(t, err)
	u1, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, "id-1", u1.SourceID)
	u3, err := r.ReadUser()
	require.NoError(t, err)
	require.Equal(t, "id-3", u3.SourceID)
	require.Equal(t, "fixed@example.com", u3.Emails[0].Value)
	require.NotNil(t, u3.Password, "the replaced identity keeps its password hash")
	require.Equal(t, map[cmf.Algorithm]int{cmf.AlgBcrypt: 2}, manifest.HashAlgorithmCounts)
}

func TestExportWithoutExportRecordIsUnchanged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]map[string]any{{"id": "id-1", "traits": map[string]any{"email": "u1@example.com"}, "state": "active"}})
	}))
	defer srv.Close()
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	manifest, err := kratos.New(kratos.NewClient(srv.URL), "default").Export(context.Background(), w, kratos.ExportOptions{})
	require.NoError(t, err)
	require.Equal(t, 1, manifest.RecordCount)
	require.Empty(t, manifest.SkippedRecords)
}
