package auth0_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/exportrecord/exportrecordtest"
	"github.com/stretchr/testify/require"
)

func TestExportRecordDropsAndReplacesUsersKeyedByUserID(t *testing.T) {
	s := newExportServer(t, exportResult, false, "completed")
	h := exportrecordtest.New(t, func(key string, rec map[string]any) map[string]any {
		switch key {
		case "google-oauth2|2":
			return exportrecordtest.Drop("social test user")
		case "auth0|1":
			rec["email"] = "fixed@example.com"
			return exportrecordtest.Replace(rec)
		}
		return map[string]any{"action": "keep"}
	})
	users, m, err := runExportCtx(t, h.Context, s, auth0.ExportOptions{Mapping: h.Mapping})
	require.NoError(t, err)

	require.ElementsMatch(t, []string{"auth0|1", "google-oauth2|2", "sms|3"}, h.Keys(), "keyed by user_id; the record without one never reaches the handler")
	require.Equal(t, "alice", h.Record("auth0|1")["username"], "the user as the export job returned it")

	require.Equal(t, 2, m.RecordCount, "the manifest counts what is written")
	require.Len(t, m.SkippedRecords, 2)
	require.Equal(t, "no user_id", m.SkippedRecords[0].Reason)
	require.Equal(t, "google-oauth2|2", m.SkippedRecords[1].SourceID)
	require.Equal(t, "social test user", m.SkippedRecords[1].Reason)

	require.Len(t, users, 2)
	require.Equal(t, "auth0|1", users[0].SourceID)
	require.Equal(t, "fixed@example.com", users[0].Emails[0].Value)
	require.Equal(t, map[string]any{"plan": "pro"}, users[0].AppMetadata, "fields the handler left alone survive the replacement")
	require.Equal(t, "sms|3", users[1].SourceID)
}
