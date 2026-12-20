package keycloak_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An admin password and a client secret given as references are resolved
// when the token is fetched, and both fetched again when the token endpoint
// refuses them: a credential rotated while the process ran needs no restart.
func TestCredentialReferencesAreRefetchedAfterARefusal(t *testing.T) {
	valid := "old-password"
	type form struct{ secret, password string }
	var seen []form
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		seen = append(seen, form{r.PostForm.Get("client_secret"), r.PostForm.Get("password")})
		if r.PostForm.Get("password") != valid {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	}))
	defer srv.Close()

	t.Setenv("IAMIGRATE_TEST_KC_PASSWORD", "old-password")
	t.Setenv("IAMIGRATE_TEST_KC_SECRET", "s1")
	newCreds := func() *keycloak.Credentials {
		return &keycloak.Credentials{TokenURL: srv.URL, ClientID: "admin-cli", Username: "admin",
			Password: "env://IAMIGRATE_TEST_KC_PASSWORD", ClientSecret: "env://IAMIGRATE_TEST_KC_SECRET"}
	}
	tok, err := newCreds().Token(context.Background(), srv.Client())
	require.NoError(t, err)
	assert.Equal(t, "tok", tok)

	// Rotated: a new client, since the first caches its access token.
	valid = "new-password"
	t.Setenv("IAMIGRATE_TEST_KC_PASSWORD", "new-password")
	t.Setenv("IAMIGRATE_TEST_KC_SECRET", "s2")
	tok, err = newCreds().Token(context.Background(), srv.Client())
	require.NoError(t, err)
	assert.Equal(t, "tok", tok)
	assert.Equal(t, []form{{"s1", "old-password"}, {"s1", "old-password"}, {"s2", "new-password"}}, seen,
		"a refusal fetches every reference again")

	// A literal password is sent as it is, and not retried.
	seen = nil
	_, err = (&keycloak.Credentials{TokenURL: srv.URL, ClientID: "admin-cli", Username: "admin", Password: "wrong"}).
		Token(context.Background(), srv.Client())
	require.Error(t, err)
	assert.Equal(t, []form{{"", "wrong"}}, seen)
}
