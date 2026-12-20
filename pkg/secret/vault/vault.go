// Package vault registers the vault:// secret reference scheme, for HashiCorp
// Vault and OpenBao.
//
//	vault://secret/data/iamigrate#auth0_token        KV v2 (the path names data/)
//	vault://secret/iamigrate#auth0_token             KV v1
//	vault://database/creds/readonly#password         a dynamic secret
//
// The part after # selects a key of the secret's data; a secret holding one
// key needs none. A query string is passed to Vault (?version=3 for a KV v2
// version).
//
// The address is $VAULT_ADDR (or $BAO_ADDR), the namespace $VAULT_NAMESPACE,
// and $VAULT_CACERT names a CA bundle to trust. The client authenticates with,
// in this order:
//
//   - a token: $VAULT_TOKEN (or $BAO_TOKEN);
//   - AppRole: $VAULT_ROLE_ID and $VAULT_SECRET_ID, on the mount
//     $VAULT_APPROLE_MOUNT (default approle);
//   - Kubernetes: the role $VAULT_K8S_ROLE, on the mount $VAULT_K8S_MOUNT
//     (default kubernetes), with the service account token read from
//     $VAULT_K8S_JWT_FILE (default /var/run/secrets/kubernetes.io/serviceaccount/token);
//   - the token file ~/.vault-token.
//
// A login is repeated when Vault refuses the token, so one that expired needs
// no restart. A dynamic secret (one with a lease) is renewed shortly before
// its lease expires, and read again when it can't be.
package vault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/iamigrate/pkg/httpx"
	"github.com/cerberauth/iamigrate/pkg/secret"
)

// Scheme is the reference scheme this package registers.
const Scheme = "vault"

const defaultK8SJWTFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"

func init() { secret.RegisterLeased(Scheme, resolve) }

// client is the process's connection to Vault, made on first use.
type client struct {
	addr, namespace string
	hc              *http.Client
	login           func(ctx context.Context, c *client) (string, error) // nil: the token is fixed

	mu    sync.Mutex
	token string
}

var (
	clientMu sync.Mutex
	shared   *client
)

// reset forgets the connection, for tests.
func reset() {
	clientMu.Lock()
	shared = nil
	clientMu.Unlock()
}

func env(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

func getClient() (*client, error) {
	clientMu.Lock()
	defer clientMu.Unlock()
	if shared != nil {
		return shared, nil
	}
	addr := env("VAULT_ADDR", "BAO_ADDR")
	if addr == "" {
		return nil, errors.New("vault: $VAULT_ADDR is not set")
	}
	if _, err := url.ParseRequestURI(addr); err != nil {
		return nil, fmt.Errorf("vault: $VAULT_ADDR is not a URL: %w", err)
	}
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if ca := os.Getenv("VAULT_CACERT"); ca != "" {
		pem, err := os.ReadFile(ca) //nolint:gosec // the CA bundle the user names in $VAULT_CACERT
		if err != nil {
			return nil, fmt.Errorf("vault: reading $VAULT_CACERT: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("vault: $VAULT_CACERT holds no certificate")
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	c := &client{
		addr:      strings.TrimSuffix(addr, "/"),
		namespace: os.Getenv("VAULT_NAMESPACE"),
		hc:        &http.Client{Timeout: 30 * time.Second, Transport: httpx.NewTransport(tr, nil)},
	}
	switch {
	case env("VAULT_TOKEN", "BAO_TOKEN") != "":
		c.token = env("VAULT_TOKEN", "BAO_TOKEN")
	case os.Getenv("VAULT_ROLE_ID") != "" && os.Getenv("VAULT_SECRET_ID") != "":
		c.login = loginAppRole
	case os.Getenv("VAULT_K8S_ROLE") != "":
		c.login = loginKubernetes
	default:
		home, err := os.UserHomeDir()
		if err == nil {
			if b, err := os.ReadFile(filepath.Join(home, ".vault-token")); err == nil && strings.TrimSpace(string(b)) != "" {
				c.token = strings.TrimSpace(string(b))
			}
		}
		if c.token == "" {
			return nil, errors.New("vault: no credentials: set $VAULT_TOKEN, or $VAULT_ROLE_ID and $VAULT_SECRET_ID (AppRole), or $VAULT_K8S_ROLE (Kubernetes)")
		}
	}
	shared = c
	return c, nil
}

func loginAppRole(ctx context.Context, c *client) (string, error) {
	mount := strings.Trim(first(os.Getenv("VAULT_APPROLE_MOUNT"), "approle"), "/")
	return c.authLogin(ctx, "auth/"+mount+"/login", map[string]string{
		"role_id": os.Getenv("VAULT_ROLE_ID"), "secret_id": os.Getenv("VAULT_SECRET_ID"),
	})
}

func loginKubernetes(ctx context.Context, c *client) (string, error) {
	mount := strings.Trim(first(os.Getenv("VAULT_K8S_MOUNT"), "kubernetes"), "/")
	jwt, err := os.ReadFile(first(os.Getenv("VAULT_K8S_JWT_FILE"), defaultK8SJWTFile)) //nolint:gosec // the token file the user names
	if err != nil {
		return "", fmt.Errorf("vault: reading the service account token: %w", err)
	}
	return c.authLogin(ctx, "auth/"+mount+"/login", map[string]string{
		"role": os.Getenv("VAULT_K8S_ROLE"), "jwt": strings.TrimSpace(string(jwt)),
	})
}

func first(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// authLogin posts credentials to a login path and returns the client token.
func (c *client) authLogin(ctx context.Context, path string, body map[string]string) (string, error) {
	b, _ := json.Marshal(body)
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	status, err := c.do(ctx, http.MethodPost, path, nil, b, "", &out)
	if err != nil {
		return "", fmt.Errorf("vault: login %s: %w", path, err)
	}
	if status >= 300 || out.Auth.ClientToken == "" {
		return "", fmt.Errorf("vault: login %s refused (status %d)", path, status)
	}
	return out.Auth.ClientToken, nil
}

// do sends a request; token is the X-Vault-Token, empty for a login. It
// decodes a JSON response into out and returns the status. Errors carry
// Vault's message, never a secret.
func (c *client) do(ctx context.Context, method, path string, query url.Values, body []byte, token string, out any) (int, error) {
	u := c.addr + "/v1/" + strings.TrimPrefix(path, "/")
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd) //nolint:gosec // the server the user names in $VAULT_ADDR
	if err != nil {
		return 0, err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req) //nolint:gosec // the server the user names in $VAULT_ADDR
	if err != nil {
		return 0, fmt.Errorf("%s %s: %w", method, "/v1/"+path, errors.Unwrap(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(b, &e)
		return resp.StatusCode, &statusError{status: resp.StatusCode, msgs: e.Errors}
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decoding the response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

type statusError struct {
	status int
	msgs   []string
}

func (e *statusError) Error() string {
	if len(e.msgs) > 0 {
		return fmt.Sprintf("status %d: %s", e.status, strings.Join(e.msgs, "; "))
	}
	return fmt.Sprintf("status %d", e.status)
}

func (e *statusError) denied() bool {
	return e.status == http.StatusForbidden || e.status == http.StatusUnauthorized
}

// authed sends a request with the client token, logging in first if there is
// none, and again if Vault refuses it.
func (c *client) authed(ctx context.Context, method, path string, query url.Values, body []byte, out any) error {
	token, err := c.currentToken(ctx, false)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, method, path, query, body, token, out)
	var se *statusError
	if errors.As(err, &se) && se.denied() && c.login != nil {
		if token, err = c.currentToken(ctx, true); err != nil {
			return err
		}
		_, err = c.do(ctx, method, path, query, body, token, out)
	}
	return err
}

func (c *client) currentToken(ctx context.Context, renew bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && !renew {
		return c.token, nil
	}
	if c.login == nil {
		return c.token, nil
	}
	t, err := c.login(ctx, c)
	if err != nil {
		return "", err
	}
	c.token = t
	return t, nil
}

// secretResponse is what reading a path returns, whatever the engine.
type secretResponse struct {
	LeaseID       string         `json:"lease_id"`
	LeaseDuration int            `json:"lease_duration"`
	Renewable     bool           `json:"renewable"`
	Data          map[string]any `json:"data"`
}

func resolve(ctx context.Context, ref string) (string, *secret.Lease, error) {
	rest := strings.TrimPrefix(ref, Scheme+"://")
	rest, key, _ := strings.Cut(rest, "#")
	rest, rawQuery, _ := strings.Cut(rest, "?")
	if rest == "" {
		return "", nil, errors.New("names no path: want vault://<mount>/<path>[#key]")
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", nil, fmt.Errorf("invalid query: %w", err)
	}
	c, err := getClient()
	if err != nil {
		return "", nil, err
	}
	var sr secretResponse
	if err := c.authed(ctx, http.MethodGet, rest, query, nil, &sr); err != nil {
		return "", nil, fmt.Errorf("vault: reading %s: %w", rest, err)
	}
	fields := sr.Data
	// KV v2 wraps the secret's data with its metadata.
	if inner, ok := fields["data"].(map[string]any); ok {
		if _, hasMeta := fields["metadata"]; hasMeta {
			fields = inner
		}
	}
	value, err := pick(fields, key)
	if err != nil {
		return "", nil, fmt.Errorf("vault: %s: %w", rest, err)
	}
	return value, c.lease(sr), nil
}

// pick returns the value of key in fields. Without a key, a secret holding a
// single key gives its value.
func pick(fields map[string]any, key string) (string, error) {
	if key == "" {
		if len(fields) != 1 {
			return "", fmt.Errorf("the secret holds %d keys: select one with #key", len(fields))
		}
		for k := range fields {
			key = k
		}
	}
	v, ok := fields[key]
	if !ok {
		return "", fmt.Errorf("the secret has no key %q", key)
	}
	switch t := v.(type) {
	case string:
		return t, nil
	case nil:
		return "", fmt.Errorf("key %q is null", key)
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
}

// lease returns the lease of a dynamic secret, nil for a static one.
func (c *client) lease(sr secretResponse) *secret.Lease {
	if sr.LeaseID == "" || sr.LeaseDuration <= 0 {
		return nil
	}
	l := &secret.Lease{Expires: time.Now().Add(time.Duration(sr.LeaseDuration) * time.Second)}
	if sr.Renewable {
		id, dur := sr.LeaseID, sr.LeaseDuration
		l.Renew = func(ctx context.Context) (time.Time, error) {
			body, _ := json.Marshal(map[string]any{"lease_id": id, "increment": dur})
			var out struct {
				LeaseDuration int `json:"lease_duration"`
			}
			if err := c.authed(ctx, http.MethodPut, "sys/leases/renew", nil, body, &out); err != nil {
				return time.Time{}, fmt.Errorf("vault: renewing a lease: %w", err)
			}
			return time.Now().Add(time.Duration(out.LeaseDuration) * time.Second), nil
		}
	}
	return l
}
