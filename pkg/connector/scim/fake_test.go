package scim_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/scim"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/stretchr/testify/require"
)

// fakeProvider ignores the filters it is sent and lists users and groups
// whole. It has ada, and refuses to create her again.
func fakeProvider(t *testing.T, users, groups string) (*httptest.Server, *[]string) {
	t.Helper()
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet {
			list := users
			if r.URL.Path == "/Groups" {
				list = groups
			}
			var resources []json.RawMessage
			require.NoError(t, json.Unmarshal([]byte(list), &resources))
			_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": len(resources), "Resources": resources})
			return
		}
		var body struct {
			UserName   string `json:"userName"`
			ExternalID string `json:"externalId"`
			Operations []struct {
				Value []struct {
					Value string `json:"value"`
				} `json:"value"`
			} `json:"Operations"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		call := r.Method + " " + r.URL.Path + " " + body.UserName + body.ExternalID
		for _, op := range body.Operations {
			for _, m := range op.Value {
				call += "+" + m.Value
			}
		}
		calls = append(calls, call)
		if r.Method == http.MethodPost && body.UserName == "Ada" {
			w.WriteHeader(http.StatusConflict)
			return
		}
		_, _ = w.Write([]byte(`{"id":"new"}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

// A provider answering a filter it doesn't support with everyone doesn't have
// another user replaced, or another group joined.
func TestImportChecksWhatAFilterReturns(t *testing.T) {
	srv, calls := fakeProvider(t,
		`[{"id":"1","userName":"bob"},{"id":"2","userName":"ada"}]`,
		`[{"id":"g1","displayName":"Admins","externalId":"unrelated"},{"id":"g2","displayName":"acme","externalId":"organization:acme"}]`)
	ada := cmf.User{
		CMFVersion: cmf.Version, SourceID: "ada", Username: "Ada",
		Memberships:      []cmf.Membership{{Organization: "acme", Roles: []string{"admin"}}},
		GlobalRoles:      []string{"admin"},
		LinkedIdentities: []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google", Subject: "1"}},
	}
	report, err := scim.New(scim.NewClient(srv.URL, "tok")).Import(t.Context(), cmfReader(t, ada), mapping.Mapping{}, connector.ImportOptions{
		Upsert: true, Organizations: []cmf.Organization{{SourceID: "acme", Name: "acme"}}, Roles: []cmf.Role{{SourceID: "admin", Name: "admin"}},
	})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Equal(t, map[string]string{"ada": "2"}, report.TargetIDs)
	require.Equal(t, []connector.PendingLink{{SourceID: "ada", Provider: "google", Subject: "1"}}, report.PendingLinks)
	require.Equal(t, []string{
		"POST /Users Adaada", "PUT /Users/2 Adaada",
		"PATCH /Groups/g2 +2",
		"POST /Groups role:admin", "PATCH /Groups/new +2", // once, though she has the role twice
	}, *calls)

	// Nobody has the userName in conflict: nobody is replaced.
	srv, calls = fakeProvider(t, `[{"id":"1","userName":"bob"}]`, `[]`)
	report, err = scim.New(scim.NewClient(srv.URL, "tok")).Import(t.Context(), cmfReader(t, ada), mapping.Mapping{}, connector.ImportOptions{Upsert: true})
	require.NoError(t, err)
	require.Len(t, report.Failed, 1)
	require.Equal(t, []string{"POST /Users Adaada"}, *calls)
}

// A token that is a secret reference is set by its transport.
func TestTokenFromASecretReference(t *testing.T) {
	t.Setenv("IAMIGRATE_TEST_SCIM_TOKEN", "tok")
	srv, _ := fakeProvider(t, `[{"id":"1","userName":"bob","photos":[{"value":""}]}]`, `[]`)
	client := scim.NewClient(srv.URL, "")
	client.HTTP.Transport = secret.BearerTransport{Base: client.HTTP.Transport, Credential: "env://IAMIGRATE_TEST_SCIM_TOKEN"}
	w := cmf.NewPlainWriter(&bytes.Buffer{})
	m, err := scim.New(client).Export(t.Context(), w, scim.ExportOptions{GroupsAs: scim.GroupsAsNone})
	require.NoError(t, err)
	require.Equal(t, 1, m.RecordCount)
}
