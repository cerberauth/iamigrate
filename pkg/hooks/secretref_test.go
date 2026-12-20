package hooks

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadSecretResolvesAReferenceHeldByTheEnvironmentOrFile(t *testing.T) {
	t.Setenv("HOOKS_TEST_VALUE", "s3cret")
	t.Setenv("HOOKS_TEST_BY_REF", "env://HOOKS_TEST_VALUE")
	got, err := ReadSecret("webhook", "HOOKS_TEST_BY_REF", "")
	require.NoError(t, err)
	assert.Equal(t, "s3cret", got)

	p := filepath.Join(t.TempDir(), "ref")
	require.NoError(t, os.WriteFile(p, []byte("env://HOOKS_TEST_VALUE\n"), 0o600))
	got, err = ReadSecret("webhook", "", p)
	require.NoError(t, err)
	assert.Equal(t, "s3cret", got)

	// A connection string is a URL itself, and stays one.
	t.Setenv("HOOKS_TEST_AMQP", "amqp://user:pw@broker:5672/")
	got, err = ReadSecret("amqp url", "HOOKS_TEST_AMQP", "")
	require.NoError(t, err)
	assert.Equal(t, "amqp://user:pw@broker:5672/", got)
}

func TestWebhookSecretRef(t *testing.T) {
	t.Setenv("HOOKS_TEST_SIGNING", "signing-key")
	cfg, err := Parse([]byte("version: 1\nhandlers: {h: {webhook: {url: 'https://example.com/hook', secret_ref: 'env://HOOKS_TEST_SIGNING'}}}"))
	require.NoError(t, err)
	d, err := New(cfg)
	require.NoError(t, err)
	require.NoError(t, d.Close())

	for _, bad := range []string{
		"secret_ref: 'env://HOOKS_TEST_SIGNING', secret_env: X",
		"secret_ref: 'not-a-reference'",
		"url: 'https://example.com/hook'",
	} {
		yaml := "version: 1\nhandlers: {h: {webhook: {url: 'https://example.com/hook', " + bad + "}}}"
		if bad == "url: 'https://example.com/hook'" {
			yaml = "version: 1\nhandlers: {h: {webhook: {" + bad + "}}}"
		}
		_, err := Parse([]byte(yaml))
		assert.Error(t, err, bad)
	}
}
