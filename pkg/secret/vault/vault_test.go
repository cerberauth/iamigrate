package vault

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeVault answers the few Vault API calls the resolver makes.
type fakeVault struct {
	mu        sync.Mutex
	validToks map[string]bool
	logins    int
	renewals  int
	reads     int
	lastQuery string
	namespace string
	renewed   string
}

func (f *fakeVault) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.namespace = r.Header.Get("X-Vault-Namespace")
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		deny := func() {
			w.WriteHeader(http.StatusForbidden)
			write(map[string]any{"errors": []string{"permission denied"}})
		}
		switch {
		case r.URL.Path == "/v1/auth/approle/login" || r.URL.Path == "/v1/auth/k8s/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["secret_id"] == "bad" || body["jwt"] == "bad" {
				deny()
				return
			}
			f.logins++
			tok := "tok-" + string(rune('0'+f.logins))
			f.validToks[tok] = true
			write(map[string]any{"auth": map[string]any{"client_token": tok}})
			return
		}
		if !f.validToks[r.Header.Get("X-Vault-Token")] {
			deny()
			return
		}
		switch r.URL.Path {
		case "/v1/secret/data/iamigrate": // KV v2
			f.reads++
			f.lastQuery = r.URL.RawQuery
			write(map[string]any{"data": map[string]any{
				"data":     map[string]any{"auth0_token": "tok-from-v2", "other": "x"},
				"metadata": map[string]any{"version": 3},
			}})
		case "/v1/kv1/iamigrate": // KV v1
			write(map[string]any{"data": map[string]any{"only": "single-value"}})
		case "/v1/database/creds/readonly": // dynamic
			f.reads++
			write(map[string]any{"lease_id": "database/creds/readonly/abc", "lease_duration": 3600, "renewable": true,
				"data": map[string]any{"username": "u" + string(rune('0'+f.reads)), "password": "p" + string(rune('0'+f.reads))}})
		case "/v1/sys/leases/renew":
			f.renewals++
			b, _ := io.ReadAll(r.Body)
			f.renewed = string(b)
			write(map[string]any{"lease_duration": 3600})
		default:
			w.WriteHeader(http.StatusNotFound)
			write(map[string]any{"errors": []string{}})
		}
	})
}

func newFake(t *testing.T, tokens ...string) (*fakeVault, string) {
	t.Helper()
	f := &fakeVault{validToks: map[string]bool{}}
	for _, tok := range tokens {
		f.validToks[tok] = true
	}
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	// Start from no credentials of the environment.
	for _, v := range []string{"VAULT_TOKEN", "BAO_TOKEN", "VAULT_ROLE_ID", "VAULT_SECRET_ID", "VAULT_K8S_ROLE", "VAULT_NAMESPACE", "BAO_ADDR"} {
		t.Setenv(v, "")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VAULT_ADDR", srv.URL)
	reset()
	t.Cleanup(reset)
	return f, srv.URL
}

func TestKVv2WithATokenAndAKey(t *testing.T) {
	f, _ := newFake(t, "root")
	t.Setenv("VAULT_TOKEN", "root")
	t.Setenv("VAULT_NAMESPACE", "team-a")

	got, _, err := resolve(context.Background(), "vault://secret/data/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-from-v2", got)
	assert.Equal(t, "team-a", f.namespace)

	_, _, err = resolve(context.Background(), "vault://secret/data/iamigrate?version=2#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "version=2", f.lastQuery)

	_, _, err = resolve(context.Background(), "vault://secret/data/iamigrate")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "select one with #key")

	_, _, err = resolve(context.Background(), "vault://secret/data/iamigrate#nope")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `no key "nope"`)
}

func TestKVv1AndASingleKeyNeedsNoSelection(t *testing.T) {
	newFake(t, "root")
	t.Setenv("VAULT_TOKEN", "root")
	got, _, err := resolve(context.Background(), "vault://kv1/iamigrate")
	require.NoError(t, err)
	assert.Equal(t, "single-value", got)
}

func TestAppRoleLoginIsRepeatedWhenTheTokenIsRefused(t *testing.T) {
	f, _ := newFake(t)
	t.Setenv("VAULT_ROLE_ID", "role")
	t.Setenv("VAULT_SECRET_ID", "sid")

	got, _, err := resolve(context.Background(), "vault://secret/data/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-from-v2", got)
	assert.Equal(t, 1, f.logins)

	// The token expires: Vault refuses it, the client logs in again.
	f.mu.Lock()
	f.validToks = map[string]bool{}
	f.mu.Unlock()
	_, _, err = resolve(context.Background(), "vault://secret/data/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, 2, f.logins)
}

func TestKubernetesLogin(t *testing.T) {
	f, _ := newFake(t)
	jwt := filepath.Join(t.TempDir(), "jwt")
	require.NoError(t, os.WriteFile(jwt, []byte("service-account-jwt\n"), 0o600))
	t.Setenv("VAULT_K8S_ROLE", "iamigrate")
	t.Setenv("VAULT_K8S_MOUNT", "k8s")
	t.Setenv("VAULT_K8S_JWT_FILE", jwt)

	got, _, err := resolve(context.Background(), "vault://secret/data/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-from-v2", got)
	assert.Equal(t, 1, f.logins)
}

func TestErrorsNameTheProblemNotTheCredential(t *testing.T) {
	newFake(t, "root")
	t.Setenv("VAULT_TOKEN", "wrong-token-value")
	_, _, err := resolve(context.Background(), "vault://secret/data/iamigrate#auth0_token")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "permission denied")
	assert.NotContains(t, err.Error(), "wrong-token-value")

	reset()
	t.Setenv("VAULT_TOKEN", "")
	_, _, err = resolve(context.Background(), "vault://secret/data/iamigrate#x")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no credentials")

	t.Setenv("VAULT_ADDR", "")
	reset()
	_, _, err = resolve(context.Background(), "vault://secret/data/iamigrate#x")
	assert.ErrorContains(t, err, "VAULT_ADDR")
}

func TestDynamicSecretCarriesALeaseThatIsRenewed(t *testing.T) {
	f, _ := newFake(t, "root")
	t.Setenv("VAULT_TOKEN", "root")

	got, lease, err := resolve(context.Background(), "vault://database/creds/readonly#password")
	require.NoError(t, err)
	assert.Equal(t, "p1", got)
	require.NotNil(t, lease)
	assert.WithinDuration(t, time.Now().Add(time.Hour), lease.Expires, time.Minute)

	expires, err := lease.Renew(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, f.renewals)
	assert.Contains(t, f.renewed, "database/creds/readonly/abc")
	assert.WithinDuration(t, time.Now().Add(time.Hour), expires, time.Minute)

	// A static secret has no lease.
	_, lease, err = resolve(context.Background(), "vault://secret/data/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Nil(t, lease)
}

func TestRegisteredWithTheResolver(t *testing.T) {
	assert.Contains(t, secret.Schemes(), "vault")
	_, err := secret.Resolve(context.Background(), "vault://")
	assert.Error(t, err)
}
