package keycloak_test

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// TestLiveKeycloakFederatedLinks links a user's social sign-in to an
// identity provider of the realm, and reads it back from a realm export.
func TestLiveKeycloakFederatedLinks(t *testing.T) {
	admin := newLiveAdmin(t)
	ctx := context.Background()
	realm := admin.setupRealm(t)
	admin.do(t, http.MethodPost, "/admin/realms/"+realm+"/identity-provider/instances", map[string]any{
		"alias": "google", "providerId": "oidc", "enabled": true,
		"config": map[string]any{
			"clientId": "id", "clientSecret": "secret",
			"authorizationUrl": "https://idp.example.com/auth", "tokenUrl": "https://idp.example.com/token",
		},
	}, nil)

	users := cmfBytes(t, cmf.User{
		CMFVersion: cmf.Version, SourceID: "fed",
		Emails:   []cmf.Contact{{Value: "fed@example.com", Primary: true}},
		Username: "fed",
		LinkedIdentities: []cmf.LinkedIdentity{
			{Kind: cmf.LinkFederated, Provider: "google-oauth2", Subject: "42"},
			{Kind: cmf.LinkFederated, Provider: "unmapped", Subject: "1"},
		},
		Provenance: cmf.Provenance{SourceConnector: "test", ExportedAt: time.Now().UTC()},
	})
	target := keycloak.New(admin.client(realm))

	_, err := target.Import(ctx, readerOf(t, users), mapping.Mapping{Providers: map[string]string{"google-oauth2": "nope"}}, connector.ImportOptions{})
	require.ErrorContains(t, err, `identity providers the target doesn't have: ["nope"]`)

	m := mapping.Mapping{Providers: map[string]string{"google-oauth2": "google"}}
	report, err := target.Import(ctx, readerOf(t, users), m, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Equal(t, []connector.PendingLink{{SourceID: "fed", Provider: "unmapped", Subject: "1"}}, report.PendingLinks)

	// Importing again, over the existing user, finds the link made.
	report, err = target.Import(ctx, readerOf(t, users), m, connector.ImportOptions{Upsert: true})
	require.NoError(t, err)
	require.Empty(t, report.Failed)

	container := os.Getenv("KEYCLOAK_CONTAINER")
	if container == "" {
		return
	}
	exportPath := filepath.Join(t.TempDir(), "realm.json")
	kcExport(t, container, realm, exportPath)
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	_, err = keycloak.New(nil).Export(ctx, w, keycloak.ExportOptions{Path: exportPath})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	u, err := readerOf(t, buf.Bytes()).ReadUser()
	require.NoError(t, err)
	require.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google", Subject: "42"}}, u.LinkedIdentities)
}

func cmfBytes(t *testing.T, users ...cmf.User) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	for _, u := range users {
		require.NoError(t, w.WriteUser(u))
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}
