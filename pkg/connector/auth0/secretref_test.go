package auth0_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A client secret given as a reference is resolved when the token is fetched,
// and fetched again when the token endpoint refuses it: a secret rotated
// while the process ran needs no restart.
func TestClientSecretReferenceIsRefetchedAfterARefusal(t *testing.T) {
	valid := "old-secret"
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		seen = append(seen, r.PostForm.Get("client_secret"))
		if r.PostForm.Get("client_secret") != valid {
			http.Error(w, `{"error":"access_denied"}`, http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	}))
	defer srv.Close()

	t.Setenv("IAMIGRATE_TEST_A0_SECRET", "old-secret")
	cc := &auth0.ClientCredentials{TokenURL: srv.URL, ClientID: "id", ClientSecret: "env://IAMIGRATE_TEST_A0_SECRET", Audience: "aud"}
	tok, err := cc.Token(context.Background(), srv.Client())
	require.NoError(t, err)
	assert.Equal(t, "tok", tok)

	// Rotated: a new client, since the first caches its access token.
	valid = "new-secret"
	t.Setenv("IAMIGRATE_TEST_A0_SECRET", "new-secret")
	cc = &auth0.ClientCredentials{TokenURL: srv.URL, ClientID: "id", ClientSecret: "env://IAMIGRATE_TEST_A0_SECRET", Audience: "aud"}
	tok, err = cc.Token(context.Background(), srv.Client())
	require.NoError(t, err)
	assert.Equal(t, "tok", tok)
	assert.Equal(t, []string{"old-secret", "old-secret", "new-secret"}, seen)

	// A literal secret is sent as it is, and not retried.
	seen = nil
	cc = &auth0.ClientCredentials{TokenURL: srv.URL, ClientID: "id", ClientSecret: "wrong", Audience: "aud"}
	_, err = cc.Token(context.Background(), srv.Client())
	require.Error(t, err)
	assert.Equal(t, []string{"wrong"}, seen)
}
