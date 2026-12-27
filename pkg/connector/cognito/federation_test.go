package cognito

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// Moto doesn't implement ListIdentityProviders' providers nor
// AdminLinkProviderForUser, so linking is checked against a fake pool that
// does.
func TestImportLinksFederatedIdentities(t *testing.T) {
	pool, client := newFakePool(t)
	var links []linkRequest
	inner := pool.serve(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Amz-Target") {
		case targetPrefix + "ListIdentityProviders":
			_, _ = w.Write([]byte(`{"Providers":[{"ProviderName":"Google"}]}`))
		case targetPrefix + "AdminLinkProviderForUser":
			var req linkRequest
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			links = append(links, req)
			pool.mu.Lock()
			defer pool.mu.Unlock()
			u := pool.users[req.DestinationUser.ProviderAttributeValue]
			u.attrs[attrIdentities] = `[{"providerName":"Google","userId":"` + req.SourceUser.ProviderAttributeValue + `"}]`
			_, _ = w.Write([]byte(`{}`))
		default:
			inner(w, r)
		}
	}))
	defer server.Close()
	client.Endpoint = server.URL
	target := New(client)

	user := testUser("fed")
	user.LinkedIdentities = []cmf.LinkedIdentity{
		{Kind: cmf.LinkFederated, Provider: "google-oauth2", Subject: "42"},
		{Kind: cmf.LinkFederated, Provider: "unmapped", Subject: "1"},
	}
	ctx := context.Background()

	_, err := target.Import(ctx, readerOf(t, user), mapping.Mapping{Providers: map[string]string{"google-oauth2": "nope"}}, connector.ImportOptions{})
	require.ErrorContains(t, err, `identity providers the target doesn't have: ["nope"]`)

	m := mapping.Mapping{Providers: map[string]string{"google-oauth2": "Google"}}
	report, err := target.Import(ctx, readerOf(t, user), m, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Equal(t, []connector.PendingLink{{SourceID: "fed", Provider: "unmapped", Subject: "1"}}, report.PendingLinks)
	require.Equal(t, []linkRequest{{
		UserPoolID:      testPool,
		DestinationUser: providerUser{ProviderName: "Cognito", ProviderAttributeValue: "fed@example.com"},
		SourceUser:      providerUser{ProviderName: "Google", ProviderAttributeName: "Cognito_Subject", ProviderAttributeValue: "42"},
	}}, links)

	// A second run finds the link made.
	_, err = target.Import(ctx, readerOf(t, user), m, connector.ImportOptions{Upsert: true})
	require.NoError(t, err)
	require.Len(t, links, 1)
}
