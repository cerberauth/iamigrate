package gcpsm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/option"
)

// useRecorded serves the Secret Manager REST responses recorded in testdata,
// by request path, to the real client of the SDK. There is no official
// emulator.
func useRecorded(t *testing.T) *[]string {
	t.Helper()
	routes := map[string]struct {
		file   string
		status int
	}{
		"/v1/projects/acme/secrets/iamigrate/versions/latest:access": {"access-latest.json", http.StatusOK},
		"/v1/projects/acme/secrets/iamigrate/versions/3:access":      {"access-v3.json", http.StatusOK},
		"/v1/projects/acme/secrets/locked/versions/latest:access":    {"permission-denied.json", http.StatusForbidden},
	}
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		route, ok := routes[r.URL.Path]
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
	NewClient = func(ctx context.Context) (API, error) {
		return secretmanager.NewRESTClient(ctx, option.WithEndpoint(srv.URL), option.WithoutAuthentication())
	}
	clientMuReset()
	t.Cleanup(func() { NewClient = old; clientMuReset() })
	return &paths
}

func clientMuReset() {
	mu.Lock()
	client = nil
	mu.Unlock()
}

func TestLatestPinnedAndKey(t *testing.T) {
	paths := useRecorded(t)
	ctx := context.Background()

	got, err := resolve(ctx, "gcpsm://projects/acme/secrets/iamigrate/versions/latest#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-4", got)

	got, err = resolve(ctx, "gcpsm://projects/acme/secrets/iamigrate/versions/3#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-3", got, "a pinned version")

	// No version means the latest.
	got, err = resolve(ctx, "gcpsm://projects/acme/secrets/iamigrate#auth0_token")
	require.NoError(t, err)
	assert.Equal(t, "tok-4", got)
	assert.Equal(t, "/v1/projects/acme/secrets/iamigrate/versions/latest:access", (*paths)[2])

	got, err = resolve(ctx, "gcpsm://projects/acme/secrets/iamigrate/versions/latest")
	require.NoError(t, err)
	assert.JSONEq(t, `{"auth0_token":"tok-4","extra":"x"}`, got, "without a key, the whole payload")

	_, err = resolve(ctx, "gcpsm://projects/acme/secrets/iamigrate/versions/latest#missing")
	assert.ErrorContains(t, err, `no key "missing"`)
}

func TestErrors(t *testing.T) {
	useRecorded(t)
	ctx := context.Background()
	_, err := resolve(ctx, "gcpsm://projects/acme/secrets/locked/versions/latest")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Permission 'secretmanager.versions.access' denied")

	for _, bad := range []string{"gcpsm://", "gcpsm://acme/iamigrate", "gcpsm://projects/acme"} {
		_, err := resolve(ctx, bad)
		assert.ErrorContains(t, err, "want gcpsm://projects/", bad)
	}
}

func TestRegistered(t *testing.T) {
	assert.Contains(t, secret.Schemes(), "gcpsm")
}
