package connector_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestVerifyFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	users := filepath.Join(dir, "users.cmf.jsonl")
	require.NoError(t, os.WriteFile(users, []byte("data"), 0o600))

	// No manifest: nothing to check against.
	require.NoError(t, connector.VerifyFile(ctx, users))

	sum := sha256.Sum256([]byte("data"))
	require.NoError(t, connector.WriteManifest(ctx, dir, connector.Manifest{Files: map[string]string{"users.cmf.jsonl": hex.EncodeToString(sum[:])}}))
	require.NoError(t, connector.VerifyFile(ctx, users))
	require.NoError(t, connector.VerifyFile(ctx, filepath.Join(dir, "users*.jsonl")))

	// A file the manifest doesn't list isn't vouched for, nor refused.
	other := filepath.Join(dir, "other.cmf.jsonl")
	require.NoError(t, os.WriteFile(other, []byte("x"), 0o600))
	require.NoError(t, connector.VerifyFile(ctx, other))

	require.NoError(t, os.WriteFile(users, []byte("changed"), 0o600))
	err := connector.VerifyFile(ctx, users)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SHA-256")
}
