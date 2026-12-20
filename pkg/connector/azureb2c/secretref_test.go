package azureb2c_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector/azureb2c"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A client secret given as a reference is resolved when the token is
// fetched, and fetched again when the token endpoint refuses it (Entra ID
// answers 400 invalid_client): a rotated secret needs no restart.
func TestClientSecretReferenceIsRefetchedAfterARefusal(t *testing.T) {
	valid := "old-secret"
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		seen = append(seen, r.PostForm.Get("client_secret"))
		if r.PostForm.Get("client_secret") != valid {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	}))
	defer srv.Close()

	t.Setenv("IAMIGRATE_TEST_B2C_SECRET", "old-secret")
	newCreds := func(secret string) *azureb2c.ClientCredentials {
		return &azureb2c.ClientCredentials{TokenURL: srv.URL, ClientID: "id", ClientSecret: secret, Scope: "https://graph.microsoft.com/.default"}
	}
	tok, err := newCreds("env://IAMIGRATE_TEST_B2C_SECRET").Token(context.Background(), srv.Client())
	require.NoError(t, err)
	assert.Equal(t, "tok", tok)

	valid = "new-secret"
	t.Setenv("IAMIGRATE_TEST_B2C_SECRET", "new-secret")
	tok, err = newCreds("env://IAMIGRATE_TEST_B2C_SECRET").Token(context.Background(), srv.Client())
	require.NoError(t, err)
	assert.Equal(t, "tok", tok)
	assert.Equal(t, []string{"old-secret", "old-secret", "new-secret"}, seen)

	seen = nil
	_, err = newCreds("wrong").Token(context.Background(), srv.Client())
	require.Error(t, err)
	assert.Equal(t, []string{"wrong"}, seen)
	assert.NotContains(t, err.Error(), "wrong", "the error doesn't echo the secret")
}
