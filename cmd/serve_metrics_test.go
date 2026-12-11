package cmd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/getargvio/argvio-go"
	"github.com/getargvio/argvio-go/cobrasdk"
	"github.com/stretchr/testify/require"
)

type collector struct {
	mu     sync.Mutex
	bodies map[string]string
}

func (c *collector) get(path string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bodies[path]
}

func useCollector(t *testing.T) (*collector, *argvio.Client) {
	t.Helper()
	for _, name := range []string{"DO_NOT_TRACK", "ARGVIO_DISABLED"} {
		t.Setenv(name, "")
	}
	c := &collector{bodies: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.bodies[r.URL.Path] += string(b)
		c.mu.Unlock()
	}))
	t.Cleanup(srv.Close)

	client, err := argvio.New("argv_live_pub_test", "iamigrate", "test",
		argvio.WithEndpoint(srv.URL),
		argvio.WithHTTPTransport(),
		argvio.WithDisableOTELEnvFallback(),
		argvio.WithConsentProvider(argvio.StaticProvider{Tier: argvio.TierBasic}),
		argvio.WithInstallIDPath(filepath.Join(t.TempDir(), "install-id")),
	)
	require.NoError(t, err)
	t.Cleanup(func() { argvio.SetDefault(nil) })
	return c, client
}

func TestStoreKind(t *testing.T) {
	for location, want := range map[string]string{
		"./jobs/":                  "dir",
		"/var/lib/iamigrate":       "dir",
		"s3://bucket/prefix":       "s3",
		"gs://bucket/prefix":       "gs",
		"azblob://acct/container":  "azblob",
		"ftp://internal.example/x": "other",
	} {
		require.Equal(t, want, storeKind(location), location)
	}
}

func TestServeSettings_AreFixedIdentifiers(t *testing.T) {
	got := serveSettingsInput{store: "s3://private-bucket/prefix", token: true, watch: true}.settings()
	require.Equal(t, map[string]string{
		"store": "s3", "auth": "on", "loopback": "off", "hooks": "off", "exec-hooks": "off", "watch": "on", "rescan": "off",
	}, got)
}

func requireSent(t *testing.T, sent string, want ...string) {
	t.Helper()
	for _, w := range want {
		require.True(t, strings.Contains(sent, w), "expected %q to be sent", w)
	}
}

func TestServeIsReportedAsAServiceRun(t *testing.T) {
	coll, client := useCollector(t)
	t.Setenv(envAPIToken, "s3cret-token")

	const secretID = "job-secret-id-123"
	work := t.TempDir()
	root := newRootCmd()
	cobrasdk.InstrumentCobra(root, client)
	t.Cleanup(func() {
		require.NoError(t, client.Shutdown(context.Background()))
		logs, metrics := coll.get("/v1/logs"), coll.get("/v1/metrics")
		requireSent(t, logs, "cli.service.started", "cli.service.config", "cli.setting.store", "cli.service.stopped", "shutdown")
		requireSent(t, metrics, "cli.operation.duration", "GET /jobs/{id}", "GET /jobs/{id}/report", "POST /jobs", "unmatched", "client_error")
		require.False(t, strings.Contains(logs+metrics, secretID), "a job ID must never be sent")
		require.False(t, strings.Contains(logs+metrics, "s3cret-token"), "the token must never be sent")
	})

	apiURL := startServeOn(t, root, filepath.Join(work, "jobs"))
	do := func(method, path string, authorized bool) {
		req, err := http.NewRequest(method, apiURL+path, strings.NewReader("{}"))
		require.NoError(t, err)
		if authorized {
			req.Header.Set("Authorization", "Bearer s3cret-token")
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
	}
	do(http.MethodGet, "/jobs/"+secretID, true)
	do(http.MethodGet, "/jobs/"+secretID+"/report", true)
	do(http.MethodPost, "/jobs", true)
	do(http.MethodPost, "/jobs", false)
}
