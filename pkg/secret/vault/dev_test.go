package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDevServer reads secrets from a Vault (or OpenBao) dev server, with a
// token and with AppRole, when VAULT_ADDR and VAULT_TOKEN (the dev root token)
// are set (see .docker/vault).
func TestDevServer(t *testing.T) {
	addr, root := os.Getenv("VAULT_ADDR"), os.Getenv("VAULT_TOKEN")
	if addr == "" || root == "" {
		t.Skip("VAULT_ADDR and VAULT_TOKEN are not set")
	}
	call := func(method, path string, body any) map[string]any {
		t.Helper()
		var rd *bytes.Reader
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
		req, err := http.NewRequest(method, addr+"/v1/"+path, rd)
		require.NoError(t, err)
		req.Header.Set("X-Vault-Token", root)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		require.Less(t, resp.StatusCode, 300, "%s %s: %v", method, path, out)
		return out
	}
	ctx := context.Background()

	// KV v2 (mounted at secret/ in dev mode) and KV v1.
	call(http.MethodPost, "secret/data/iamigrate", map[string]any{"data": map[string]any{"auth0_token": "tok-v2", "other": "x"}})
	call(http.MethodPost, "sys/mounts/kv1", map[string]any{"type": "kv", "options": map[string]string{"version": "1"}})
	call(http.MethodPost, "kv1/iamigrate", map[string]any{"auth0_token": "tok-v1"})

	reset()
	got, _, err := resolve(ctx, "vault://secret/data/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-v2", got)
	got, _, err = resolve(ctx, "vault://kv1/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-v1", got)
	_, _, err = resolve(ctx, "vault://secret/data/iamigrate")
	assert.ErrorContains(t, err, "select one with #key")

	// AppRole, with a policy that reads the secret and nothing else.
	call(http.MethodPut, "sys/policies/acl/iamigrate", map[string]any{"policy": `path "secret/data/iamigrate" { capabilities = ["read"] }`})
	call(http.MethodPost, "sys/auth/approle", map[string]any{"type": "approle"})
	call(http.MethodPost, "auth/approle/role/iamigrate", map[string]any{"token_policies": "iamigrate", "token_ttl": "1h"})
	roleID := call(http.MethodGet, "auth/approle/role/iamigrate/role-id", nil)["data"].(map[string]any)["role_id"].(string)
	secretID := call(http.MethodPost, "auth/approle/role/iamigrate/secret-id", nil)["data"].(map[string]any)["secret_id"].(string)

	t.Setenv("VAULT_TOKEN", "")
	t.Setenv("VAULT_ROLE_ID", roleID)
	t.Setenv("VAULT_SECRET_ID", secretID)
	reset()
	got, _, err = resolve(ctx, "vault://secret/data/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-v2", got)
	_, _, err = resolve(ctx, "vault://kv1/iamigrate#auth0_token")
	assert.ErrorContains(t, err, "permission denied")
}
