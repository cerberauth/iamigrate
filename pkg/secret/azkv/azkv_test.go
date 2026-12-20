package azkv

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeCredential struct{}

func (fakeCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "test-token", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// clientTo makes the real Key Vault client talk to the test server, over its
// self-signed certificate.
func clientTo(srv *httptest.Server) func(string) (API, error) {
	return func(vaultURL string) (API, error) {
		return azsecrets.NewClient(srv.URL, fakeCredential{}, &azsecrets.ClientOptions{
			ClientOptions:                        azcore.ClientOptions{Transport: srv.Client()},
			DisableChallengeResourceVerification: true,
		})
	}
}

// useRecorded serves the Key Vault REST responses recorded in testdata, by
// request path, with the bearer challenge a real vault sends first. There is
// no official emulator.
func useRecorded(t *testing.T) *[]string {
	t.Helper()
	routes := map[string]struct {
		file   string
		status int
	}{
		"/secrets/iamigrate-auth0":                                  {"secret-current.json", http.StatusOK},
		"/secrets/iamigrate-auth0/fedcba9876543210fedcba9876543210": {"secret-pinned.json", http.StatusOK},
		"/secrets/iamigrate-auth0-token":                            {"secret-plain.json", http.StatusOK},
		"/secrets/locked":                                           {"forbidden.json", http.StatusForbidden},
	}
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/tenant", resource="https://vault.azure.net"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// The client asks for the current version with a trailing slash; the
		// service takes either.
		path := strings.TrimSuffix(r.URL.Path, "/")
		mu.Lock()
		seen = append(seen, path)
		mu.Unlock()
		route, ok := routes[path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filepath.Join("testdata", route.file))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(route.status)
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)

	old := NewClient
	NewClient = clientTo(srv)
	resetClients()
	t.Cleanup(func() { NewClient = old; resetClients() })
	return &seen
}

func resetClients() {
	mu.Lock()
	clients = map[string]API{}
	mu.Unlock()
}

func TestCurrentPinnedAndKey(t *testing.T) {
	seen := useRecorded(t)
	ctx := context.Background()

	got, err := resolve(ctx, "azkv://acme-vault/iamigrate-auth0#token")
	require.NoError(t, err)
	assert.Equal(t, "tok-current", got)

	got, err = resolve(ctx, "azkv://acme-vault/iamigrate-auth0/fedcba9876543210fedcba9876543210#token")
	require.NoError(t, err)
	assert.Equal(t, "tok-pinned", got, "a pinned version")

	got, err = resolve(ctx, "azkv://acme-vault.vault.azure.net/iamigrate-auth0-token")
	require.NoError(t, err)
	assert.Equal(t, "plain-token", got)

	_, err = resolve(ctx, "azkv://acme-vault/iamigrate-auth0#missing")
	assert.ErrorContains(t, err, `no key "missing"`)

	assert.Equal(t, []string{
		"/secrets/iamigrate-auth0",
		"/secrets/iamigrate-auth0/fedcba9876543210fedcba9876543210",
		"/secrets/iamigrate-auth0-token",
		"/secrets/iamigrate-auth0",
	}, *seen)
}

func TestErrors(t *testing.T) {
	useRecorded(t)
	ctx := context.Background()
	_, err := resolve(ctx, "azkv://acme-vault/locked")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not have secrets get permission")

	for _, bad := range []string{"azkv://", "azkv://acme-vault", "azkv://acme-vault/", "azkv://acme-vault/name/ver/extra"} {
		_, err := resolve(ctx, bad)
		assert.ErrorContains(t, err, "want azkv://", bad)
	}
}

func TestRegistered(t *testing.T) {
	assert.Contains(t, secret.Schemes(), "azkv")
}

// TestLowkeyVault reads a secret through Lowkey Vault, an Azure Key Vault
// emulator, when LOWKEY_VAULT_URL is set (see .docker/lowkey-vault).
func TestLowkeyVault(t *testing.T) {
	base := os.Getenv("LOWKEY_VAULT_URL")
	if base == "" {
		t.Skip("LOWKEY_VAULT_URL is not set")
	}
	ctx := context.Background()
	opts := &azsecrets.ClientOptions{
		ClientOptions:                        azcore.ClientOptions{Transport: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}}, //nolint:gosec // the emulator's self-signed certificate
		DisableChallengeResourceVerification: true,
	}
	admin, err := azsecrets.NewClient(base, fakeCredential{}, opts)
	require.NoError(t, err)
	value := `{"token":"tok-lowkey"}`
	_, err = admin.SetSecret(ctx, "iamigrate-auth0", azsecrets.SetSecretParameters{Value: &value}, nil)
	require.NoError(t, err)

	old := NewClient
	NewClient = func(vaultURL string) (API, error) { return azsecrets.NewClient(vaultURL, fakeCredential{}, opts) }
	resetClients()
	t.Cleanup(func() { NewClient = old; resetClients() })

	got, err := resolve(ctx, "azkv://"+base[len("https://"):]+"/iamigrate-auth0#token")
	require.NoError(t, err)
	assert.Equal(t, "tok-lowkey", got)
}
