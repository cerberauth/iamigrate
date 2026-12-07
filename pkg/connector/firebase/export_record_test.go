package firebase_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/exportrecord/exportrecordtest"
	"github.com/stretchr/testify/require"
)

func TestExportRecordDropsAndReplacesAccountsKeyedByLocalID(t *testing.T) {
	hash, _ := base64.StdEncoding.DecodeString(vectorHash)
	salt, _ := base64.StdEncoding.DecodeString(vectorSalt)
	pw := base64.URLEncoding.EncodeToString(hash)
	sl := base64.URLEncoding.EncodeToString(salt)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/projects/"+testProject+"/accounts:batchGet", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"users": []map[string]any{
			{"localId": "uid-1", "email": "ada@example.com", "passwordHash": pw, "salt": sl, "providerUserInfo": []map[string]any{{"providerId": "password"}}},
			{"localId": "uid-2", "email": "qa-bot@example.com", "providerUserInfo": []map[string]any{{"providerId": "password"}}},
			{"localId": "uid-3", "email": "typo@example", "passwordHash": pw, "salt": sl, "providerUserInfo": []map[string]any{{"providerId": "password"}}},
		}})
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	h := exportrecordtest.New(t, func(key string, rec map[string]any) map[string]any {
		switch key {
		case "uid-2":
			return exportrecordtest.Drop("qa account")
		case "uid-3":
			rec["email"] = "fixed@example.com"
			return exportrecordtest.Replace(rec)
		}
		return map[string]any{"action": "keep"}
	})

	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	manifest, err := firebase.New(newTestClient(server.URL)).Export(h.Context, w, firebase.ExportOptions{Scrypt: &vectorConfig, Mapping: h.Mapping})
	require.NoError(t, err)
	require.NoError(t, w.Close())

	require.ElementsMatch(t, []string{"uid-1", "uid-2", "uid-3"}, h.Keys(), "keyed by the account's localId")
	require.Equal(t, "ada@example.com", h.Record("uid-1")["email"])
	for _, k := range h.Keys() {
		require.NotContains(t, h.Record(k), "passwordHash", "hashes are not sent")
		require.NotContains(t, h.Record(k), "salt")
	}

	require.Equal(t, 2, manifest.RecordCount)
	require.Equal(t, "uid-2", manifest.SkippedRecords[0].SourceID)
	require.Equal(t, "qa account", manifest.SkippedRecords[0].Reason)
	require.Equal(t, map[cmf.Algorithm]int{cmf.AlgScrypt: 2}, manifest.HashAlgorithmCounts, "the replaced account keeps its hash")
	users := readAll(t, buf.Bytes())
	require.Len(t, users, 2)
	require.Equal(t, "fixed@example.com", users[1].Emails[0].Value)
}

func TestExportWithoutExportRecordIsUnchanged(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/projects/"+testProject+"/accounts:batchGet", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"users": []map[string]any{{"localId": "uid-1", "email": "a@example.com", "providerUserInfo": []map[string]any{{"providerId": "password"}}}}})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	manifest, err := firebase.New(newTestClient(server.URL)).Export(context.Background(), w, firebase.ExportOptions{})
	require.NoError(t, err)
	require.Equal(t, 1, manifest.RecordCount)
}
