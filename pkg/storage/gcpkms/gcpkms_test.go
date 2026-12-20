package gcpkms

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	"filippo.io/age"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/api/option"
)

const key = "projects/acme/locations/europe-west1/keyRings/iamigrate/cryptoKeys/migration"

// fakeKMS is a Cloud KMS REST endpoint wrapping with AES-GCM, the additional
// authenticated data bound as KMS binds it. It keeps what it was asked.
type fakeKMS struct {
	aead cipher.AEAD
	mu   sync.Mutex
	aads []string
	urls []string
}

func newFakeKMS(t *testing.T) (*fakeKMS, *httptest.Server) {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	b, err := aes.NewCipher(k)
	require.NoError(t, err)
	g, err := cipher.NewGCM(b)
	require.NoError(t, err)
	f := &fakeKMS{aead: g}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeKMS) serve(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Plaintext, Ciphertext, AdditionalAuthenticatedData string
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	aad, _ := base64.StdEncoding.DecodeString(in.AdditionalAuthenticatedData)
	f.mu.Lock()
	f.aads = append(f.aads, string(aad))
	f.urls = append(f.urls, r.URL.Path)
	f.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, ":encrypt"):
		pt, _ := base64.StdEncoding.DecodeString(in.Plaintext)
		nonce := make([]byte, f.aead.NonceSize())
		_, _ = rand.Read(nonce)
		ct := f.aead.Seal(nonce, nonce, pt, aad)
		_ = json.NewEncoder(w).Encode(map[string]any{"name": key + "/cryptoKeyVersions/1", "ciphertext": base64.StdEncoding.EncodeToString(ct)})
	case strings.HasSuffix(r.URL.Path, ":decrypt"):
		ct, _ := base64.StdEncoding.DecodeString(in.Ciphertext)
		pt, err := f.aead.Open(nil, ct[:f.aead.NonceSize()], ct[f.aead.NonceSize():], aad)
		if err != nil {
			http.Error(w, `{"error":{"code":400,"message":"Decryption failed: the ciphertext is invalid.","status":"INVALID_ARGUMENT"}}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"plaintext": base64.StdEncoding.EncodeToString(pt)})
	default:
		http.NotFound(w, r)
	}
}

// useFake points the client at the fake endpoint, through the real REST
// client of the SDK.
func useFake(t *testing.T) *fakeKMS {
	t.Helper()
	f, srv := newFakeKMS(t)
	old := NewClient
	NewClient = func(ctx context.Context) (API, error) {
		return kms.NewKeyManagementRESTClient(ctx, option.WithEndpoint(srv.URL), option.WithoutAuthentication())
	}
	clientMu.Lock()
	client = nil
	clientMu.Unlock()
	t.Cleanup(func() { NewClient = old })
	return f
}

func TestFilesAreWrappedByKMSAndBoundToTheirRoleAndJob(t *testing.T) {
	fake := useFake(t)
	rec, err := storage.ParseRecipient("gcpkms://" + key)
	require.NoError(t, err)
	ctx := storage.WithCrypto(context.Background(), storage.Crypto{Recipients: []storage.Recipient{rec}, Job: "job-42"})
	path := filepath.Join(t.TempDir(), "users.cmf.jsonl.gz")

	require.NoError(t, storage.WriteFileAs(ctx, path, []byte("hashes"), storage.RoleUsers))

	require.Len(t, fake.aads, 1)
	assert.Equal(t, "iamigrate:role=users;iamigrate:job=job-42", fake.aads[0])
	assert.Equal(t, "/v1/"+key+":encrypt", fake.urls[0])

	stored, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(stored), "hashes")
	assert.Contains(t, string(stored), "-> gcpkms "+key+" users job-42")

	// Reading needs no flag: the header names the key. The key version a
	// wrap used is not part of what is asked to decrypt.
	got, err := storage.ReadFile(context.Background(), path)
	require.NoError(t, err)
	assert.Equal(t, "hashes", string(got))
	assert.Equal(t, "/v1/"+key+":decrypt", fake.urls[1])
	assert.Equal(t, fake.aads[0], fake.aads[1], "the same context unwraps it")
}

func TestAWrappedKeyMovedToAnotherRoleIsRefused(t *testing.T) {
	useFake(t)
	rec, err := storage.ParseRecipient("gcpkms://" + key)
	require.NoError(t, err)
	ctx := storage.WithCrypto(context.Background(), storage.Crypto{Recipients: []storage.Recipient{rec}})
	path := filepath.Join(t.TempDir(), "f")
	require.NoError(t, storage.WriteFileAs(ctx, path, []byte("x"), storage.RoleUsers))

	stored, err := os.ReadFile(path)
	require.NoError(t, err)
	tampered := bytes.Replace(stored, []byte(" users -"), []byte(" report -"), 1)
	require.NotEqual(t, stored, tampered)
	require.NoError(t, os.WriteFile(path, tampered, 0o600))
	_, err = storage.ReadFile(context.Background(), path)
	require.Error(t, err)
}

func TestAnAgeBreakGlassRecipientReadsWithoutKMS(t *testing.T) {
	useFake(t)
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	recs, err := storage.ParseRecipients([]string{"gcpkms://" + key, "age:" + id.Recipient().String()})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "f")
	require.NoError(t, storage.WriteFileAs(storage.WithCrypto(context.Background(), storage.Crypto{Recipients: recs}), path, []byte("x"), storage.RoleReport))

	NewClient = func(context.Context) (API, error) { return nil, assert.AnError }
	clientMu.Lock()
	client = nil
	clientMu.Unlock()
	got, err := storage.ReadFile(storage.WithCrypto(context.Background(), storage.Crypto{Identities: []age.Identity{id}}), path)
	require.NoError(t, err)
	assert.Equal(t, "x", string(got))
}

func TestBadSpecs(t *testing.T) {
	for _, spec := range []string{"gcpkms://", "gcpkms://my-key", "gcpkms://" + key + "?x=1"} {
		_, err := storage.ParseRecipient(spec)
		assert.Error(t, err, spec)
	}
	assert.Contains(t, storage.RecipientSchemes(), "gcpkms")
}
