package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newAgeKey(t *testing.T) (recipient, identityFile string) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	identityFile = filepath.Join(t.TempDir(), "key.txt")
	require.NoError(t, os.WriteFile(identityFile, []byte(id.String()+"\n"), 0o600))
	return "age:" + id.Recipient().String(), identityFile
}

func TestEncryptedFixtureValidatesWithAnIdentity(t *testing.T) {
	recipient, identity := newAgeKey(t)
	dir := t.TempDir()
	generateFixture(t, dir, "--encrypt", recipient)

	for _, name := range []string{"users.cmf.jsonl.gz", "answer-key.json"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		assert.True(t, bytes.HasPrefix(b, []byte("age-encryption.org/v1")), "%s is encrypted", name)
	}
	// The manifest and the mapping vouch for the files without holding secrets.
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	require.NoError(t, err)
	assert.Contains(t, string(b), "users.cmf.jsonl.gz")

	users := filepath.Join(dir, "users.cmf.jsonl.gz")
	_, _, err = runRootCmd(t, "validate", "--target", "kratos", "--in", users)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--identity")

	stdout, _, err := runRootCmd(t, "validate", "--target", "kratos", "--in", users, "--identity", identity)
	require.NoError(t, err)
	assert.Contains(t, stdout, "checked 5 users")
}

func TestSetPasswordsEncryptsItsOutputsAndReadsEncryptedInput(t *testing.T) {
	recipient, identity := newAgeKey(t)
	dir := t.TempDir()
	generateFixture(t, dir, "--encrypt", recipient)

	out := filepath.Join(dir, "with-passwords.cmf.jsonl.gz")
	passwords := filepath.Join(dir, "passwords.csv")
	_, _, err := runRootCmd(t, "set-passwords", "--in", filepath.Join(dir, "users.cmf.jsonl.gz"), "--out", out,
		"--hash", "bcrypt:cost=4", "--passwords-out", passwords, "--overwrite", "--identity", identity, "--encrypt", recipient)
	require.NoError(t, err)

	b, err := os.ReadFile(passwords)
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(b, []byte("age-encryption.org/v1")), "the cleartext passwords are encrypted")

	_, _, err = runRootCmd(t, "validate", "--target", "kratos", "--in", out, "--identity", identity)
	require.NoError(t, err)
}

func TestEncryptRefusesAnUnknownRecipient(t *testing.T) {
	_, _, err := runRootCmd(t, "testdata", "generate", "--hash", "bcrypt:cost=4", "--out", t.TempDir(), "--encrypt", "age:nonsense")
	require.Error(t, err)
	_, _, err = runRootCmd(t, "testdata", "generate", "--hash", "bcrypt:cost=4", "--out", t.TempDir(), "--encrypt", "pgp:abc")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "age")
}

func TestExportWritesEncryptedAndFlagsMetadataKeys(t *testing.T) {
	recipient, identity := newAgeKey(t)
	dir := t.TempDir()
	in := filepath.Join(dir, "users.csv")
	require.NoError(t, os.WriteFile(in, []byte("source_id,email,custom_tier\nu1,a@example.com,gold\n"), 0o600))
	out := filepath.Join(dir, "out")
	_, _, err := runRootCmd(t, "export", "--source", "flatfile", "--in", in, "--out", out, "--encrypt", recipient)
	require.NoError(t, err)

	b, err := os.ReadFile(filepath.Join(out, "users.cmf.jsonl.gz"))
	require.NoError(t, err)
	assert.True(t, bytes.HasPrefix(b, []byte("age-encryption.org/v1")))
	m, err := os.ReadFile(filepath.Join(out, "mapping.yaml"))
	require.NoError(t, err)
	assert.Contains(t, string(m), "custom_tier", "the metadata keys come from the users written, though the file isn't read back")

	_, _, err = runRootCmd(t, "validate", "--target", "kratos", "--in", filepath.Join(out, "users.cmf.jsonl.gz"), "--identity", identity)
	require.NoError(t, err)
}

// --hooks and the crypto flags are both PersistentPreRunE hooks of the same
// commands: each must still run when the other is given. Every command below
// reads an encrypted file (or writes one) and fires its hook.
func TestHooksWorkWithEncryptAndIdentity(t *testing.T) {
	var events []string
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env map[string]any
		require.NoError(t, json.NewDecoder(r.Body).Decode(&env))
		name, _ := env["hook"].(string)
		events = append(events, name)
		if name == "import.before" {
			io.WriteString(w, `{"allow": false}`)
			return
		}
		io.WriteString(w, `{}`)
	}))
	defer hookSrv.Close()
	// A Kratos holding no identity: diff runs to its verify.after hook.
	kratosSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `[]`)
	}))
	defer kratosSrv.Close()
	t.Setenv("CMD_HOOK_SECRET", "s")

	recipient, identity := newAgeKey(t)
	dir := t.TempDir()
	generateFixture(t, dir, "--encrypt", recipient)
	users := filepath.Join(dir, "users.cmf.jsonl.gz")
	hooksPath := filepath.Join(t.TempDir(), "hooks.yaml")
	require.NoError(t, os.WriteFile(hooksPath, []byte("version: 1\nhandlers: {rx: {webhook: {url: '"+hookSrv.URL+"', secret_env: CMD_HOOK_SECRET}}}\n"+
		"events: {validate.after: {handler: rx}, export.after: {handler: rx}, import.before: {handler: rx}, verify.after: {handler: rx}}\n"), 0o600))

	t.Run("validate", func(t *testing.T) {
		events = nil
		stdout, _, err := runRootCmd(t, "validate", "--target", "kratos", "--in", users, "--identity", identity, "--hooks", hooksPath)
		require.NoError(t, err)
		assert.Contains(t, stdout, "checked 5 users")
		assert.Equal(t, []string{"validate.after"}, events)
	})

	t.Run("import", func(t *testing.T) {
		events = nil
		_, _, err := runRootCmd(t, "import", "kratos", "--in", users, "--admin-url", kratosSrv.URL,
			"--identity", identity, "--encrypt", recipient, "--hooks", hooksPath)
		require.ErrorContains(t, err, "import.before")
		assert.Equal(t, []string{"import.before"}, events)
	})

	t.Run("diff", func(t *testing.T) {
		events = nil
		_, _, err := runRootCmd(t, "diff", "kratos", "--in", users, "--admin-url", kratosSrv.URL, "--identity", identity, "--hooks", hooksPath)
		require.NoError(t, err)
		assert.Equal(t, []string{"verify.after"}, events)
	})

	t.Run("export", func(t *testing.T) {
		events = nil
		in := filepath.Join(t.TempDir(), "in.csv")
		require.NoError(t, os.WriteFile(in, []byte("email\njane@example.com\n"), 0o600))
		out := filepath.Join(t.TempDir(), "out")
		_, _, err := runRootCmd(t, "export", "--source", "flatfile", "--in", in, "--out", out,
			"--encrypt", recipient, "--identity", identity, "--hooks", hooksPath)
		require.NoError(t, err)
		assert.Equal(t, []string{"export.after"}, events)
		b, err := os.ReadFile(filepath.Join(out, "users.cmf.jsonl.gz"))
		require.NoError(t, err)
		assert.True(t, bytes.HasPrefix(b, []byte("age-encryption.org/v1")), "the export is encrypted")
	})
}
