package storage_test

import (
	"bytes"
	"context"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memBackend is a remote store held in memory.
type memBackend struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (m *memBackend) Open(_ context.Context, u *url.URL) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[u.Path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memBackend) Create(_ context.Context, u *url.URL) (storage.Writer, error) {
	return &memWriter{m: m, path: u.Path}, nil
}

func (m *memBackend) List(context.Context, *url.URL) ([]string, error) {
	return nil, storage.ErrNotSupported
}

type memWriter struct {
	m    *memBackend
	path string
	buf  bytes.Buffer
	done bool
}

func (w *memWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *memWriter) Commit() error {
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	w.m.files[w.path] = w.buf.Bytes()
	w.done = true
	return nil
}
func (w *memWriter) Close() error { return nil }

var remote = &memBackend{files: map[string][]byte{}}

func init() { storage.Register("testmem", remote) }

func newKey(t *testing.T) (*age.X25519Identity, string) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	return id, "age:" + id.Recipient().String()
}

func cryptoCtx(t *testing.T, recipients []string, ids ...age.Identity) context.Context {
	t.Helper()
	rs, err := storage.ParseRecipients(recipients)
	require.NoError(t, err)
	return storage.WithCrypto(context.Background(), storage.Crypto{Recipients: rs, Identities: ids})
}

func TestEncryptedFileRoundTripsAndIsDetectedOnRead(t *testing.T) {
	id, spec := newKey(t)
	path := filepath.Join(t.TempDir(), "users.cmf.jsonl.gz")

	require.NoError(t, storage.WriteFileAs(cryptoCtx(t, []string{spec}), path, []byte("secret hashes"), storage.RoleUsers))

	stored, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(stored), "secret hashes")
	assert.True(t, bytes.HasPrefix(stored, []byte("age-encryption.org/v1")))

	// Read back with the identity, no flag saying the file is encrypted.
	b, err := storage.ReadFile(cryptoCtx(t, nil, id), path)
	require.NoError(t, err)
	assert.Equal(t, "secret hashes", string(b))

	// Without one, the error says what to do.
	_, err = storage.ReadFile(context.Background(), path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--identity")

	// With another one, it says it doesn't fit.
	other, _ := newKey(t)
	_, err = storage.ReadFile(cryptoCtx(t, nil, other), path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "none of the --identity keys")
}

func TestSeveralRecipientsCanEachDecrypt(t *testing.T) {
	a, specA := newKey(t)
	b, specB := newKey(t)
	path := filepath.Join(t.TempDir(), "f")
	require.NoError(t, storage.WriteFileAs(cryptoCtx(t, []string{specA, specB}), path, []byte("x"), storage.RoleReport))
	for _, id := range []age.Identity{a, b} {
		got, err := storage.ReadFile(cryptoCtx(t, nil, id), path)
		require.NoError(t, err)
		assert.Equal(t, "x", string(got))
	}
}

func TestArmoredFilesAreDecrypted(t *testing.T) {
	id, _ := newKey(t)
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, id.Recipient())
	require.NoError(t, err)
	_, _ = w.Write([]byte("armored"))
	require.NoError(t, w.Close())
	require.NoError(t, aw.Close())
	path := filepath.Join(t.TempDir(), "f.age")
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))

	got, err := storage.ReadFile(cryptoCtx(t, nil, id), path)
	require.NoError(t, err)
	assert.Equal(t, "armored", string(got))
}

func TestAbortedEncryptedWriteLeavesNothing(t *testing.T) {
	_, spec := newKey(t)
	path := filepath.Join(t.TempDir(), "f")
	w, err := storage.CreateAs(cryptoCtx(t, []string{spec}), path, storage.RoleUsers)
	require.NoError(t, err)
	_, _ = w.Write([]byte("partial"))
	require.NoError(t, w.Close())
	_, err = os.Stat(path)
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestCleartextSecretsAreNotWrittenToARemoteStore(t *testing.T) {
	ctx := context.Background()
	for _, role := range []storage.Role{storage.RolePasswords, storage.RoleAnswerKey} {
		_, err := storage.CreateAs(ctx, "testmem://bucket/passwords.csv", role)
		require.Error(t, err, role)
		assert.Contains(t, err.Error(), "--allow-plaintext")
	}

	// Unless asked to.
	allow := storage.WithCrypto(ctx, storage.Crypto{AllowPlaintext: true})
	require.NoError(t, storage.WriteFileAs(allow, "testmem://bucket/passwords.csv", []byte("pw"), storage.RolePasswords))

	// Other files, and local ones, are fine in clear.
	require.NoError(t, storage.WriteFileAs(ctx, "testmem://bucket/users.cmf.jsonl", []byte("u"), storage.RoleUsers))
	require.NoError(t, storage.WriteFileAs(ctx, filepath.Join(t.TempDir(), "passwords.csv"), []byte("pw"), storage.RolePasswords))

	// Encrypted, a secret may go to a remote store.
	id, spec := newKey(t)
	require.NoError(t, storage.WriteFileAs(cryptoCtx(t, []string{spec}), "testmem://bucket/enc.csv", []byte("pw"), storage.RolePasswords))
	got, err := storage.ReadFile(cryptoCtx(t, nil, id), "testmem://bucket/enc.csv")
	require.NoError(t, err)
	assert.Equal(t, "pw", string(got))
}

func TestParseRecipient(t *testing.T) {
	_, spec := newKey(t)
	r, err := storage.ParseRecipient(spec)
	require.NoError(t, err)
	assert.Equal(t, spec, r.String())

	for _, bad := range []string{"age1nonsense", "age:nonsense", "awskms://alias/x", "plain"} {
		_, err := storage.ParseRecipient(bad)
		assert.Error(t, err, bad)
	}
	_, err = storage.ParseRecipient("age:nonsense")
	assert.Contains(t, err.Error(), "age1")
}

func TestLoadIdentities(t *testing.T) {
	id, _ := newKey(t)
	p := filepath.Join(t.TempDir(), "key.txt")
	require.NoError(t, os.WriteFile(p, []byte("# created by test\n"+id.String()+"\n"), 0o600))
	ids, err := storage.LoadIdentities([]string{p})
	require.NoError(t, err)
	assert.Len(t, ids, 1)

	_, err = storage.LoadIdentities([]string{filepath.Join(t.TempDir(), "missing")})
	assert.Error(t, err)
}
