package auth0_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/stretchr/testify/require"
)

// A primary database user with one linked database user and one social
// identity.
const linkedIdentitiesJSON = `[
  {"connection":"Username-Password-Authentication","provider":"auth0","user_id":"p1","isSocial":false},
  {"connection":"Legacy","provider":"auth0","user_id":"s1","isSocial":false,"profileData":{"email":"old@example.com","email_verified":true,"username":"old"}},
  {"connection":"google-oauth2","provider":"google-oauth2","user_id":"42","isSocial":true,"profileData":{"email":"a@gmail.example"}},
  {"connection":"Legacy","provider":"auth0","user_id":"s2","isSocial":false,"profileData":{"name":"nothing to sign in with"}}
]`

func compactJSON(t *testing.T, s string) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, json.Compact(&buf, []byte(s)))
	return buf.String()
}

func requireLinked(t *testing.T, u cmf.User, m connector.Manifest) {
	t.Helper()
	require.Equal(t, []cmf.LinkedIdentity{
		{Kind: cmf.LinkLocal, SourceID: "auth0|s1", Username: "old", Emails: []cmf.Contact{{Value: "old@example.com", Verified: true, Primary: true}}},
		{Kind: cmf.LinkFederated, Provider: "google-oauth2", Subject: "42"},
	}, u.LinkedIdentities)
	require.Equal(t, []connector.DroppedIdentifier{{SourceID: u.SourceID, Kind: "local", Value: "auth0|s2"}}, m.DroppedIdentifiers)
}

func TestExportLinkedIdentitiesFromTheJob(t *testing.T) {
	result := `{"user_id":"auth0|p1","email":"a@example.com","identities":` + compactJSON(t, linkedIdentitiesJSON) + `}
{"user_id":"google-oauth2|7","email":"b@example.com","identities":[{"connection":"google-oauth2","provider":"google-oauth2","user_id":"7","isSocial":true}]}
`
	users, manifest, err := runExport(t, newExportServer(t, result, false, "completed"), auth0.ExportOptions{})
	require.NoError(t, err)
	require.Len(t, users, 2)
	requireLinked(t, users[0], manifest)
	// A social user's own login is a federated identity too: nothing else
	// says what it is.
	require.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google-oauth2", Subject: "7"}}, users[1].LinkedIdentities)
}

// A job that doesn't return identities has them read user by user.
func TestExportLinkedIdentitiesFromTheAPI(t *testing.T) {
	s := newExportServer(t, `{"user_id":"auth0|p1","email":"a@example.com"}`+"\n", false, "completed")
	orig := s.Config.Handler
	calls := 0
	s.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/users/auth0|p1" {
			orig.ServeHTTP(w, r)
			return
		}
		require.Equal(t, "identities", r.URL.Query().Get("fields"))
		if calls++; calls == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"identities":` + linkedIdentitiesJSON + `}`))
	})
	users, manifest, err := runExport(t, s, auth0.ExportOptions{})
	require.NoError(t, err)
	require.Equal(t, 2, calls)
	requireLinked(t, users[0], manifest)

	// Without the identities field, nothing is read.
	calls = 0
	s.polls = 0
	users, _, err = runExport(t, s, auth0.ExportOptions{Fields: []string{"email"}})
	require.NoError(t, err)
	require.Zero(t, calls)
	require.Empty(t, users[0].LinkedIdentities)
}
