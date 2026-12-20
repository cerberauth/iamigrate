package azurekeyvault

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const keyURL = "https://acme-vault.vault.azure.net/keys/iamigrate-key"

// fakeVault wraps with AES-GCM, and names the key version it used.
type fakeVault struct {
	aead   cipher.AEAD
	wraps  []azkeys.KeyOperationParameters
	names  []string
	vaults []string
}

func newFakeVault(t *testing.T) *fakeVault {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	b, err := aes.NewCipher(k)
	require.NoError(t, err)
	g, err := cipher.NewGCM(b)
	require.NoError(t, err)
	return &fakeVault{aead: g}
}

func (f *fakeVault) WrapKey(_ context.Context, name, version string, p azkeys.KeyOperationParameters, _ *azkeys.WrapKeyOptions) (azkeys.WrapKeyResponse, error) {
	f.wraps = append(f.wraps, p)
	f.names = append(f.names, name+"/"+version)
	nonce := make([]byte, f.aead.NonceSize())
	_, _ = rand.Read(nonce)
	kid := azkeys.ID(keyURL + "/0123456789abcdef")
	return azkeys.WrapKeyResponse{KeyOperationResult: azkeys.KeyOperationResult{KID: &kid, Result: f.aead.Seal(nonce, nonce, p.Value, nil)}}, nil
}

func (f *fakeVault) UnwrapKey(_ context.Context, name, version string, p azkeys.KeyOperationParameters, _ *azkeys.UnwrapKeyOptions) (azkeys.UnwrapKeyResponse, error) {
	f.names = append(f.names, name+"/"+version)
	n := f.aead.NonceSize()
	pt, err := f.aead.Open(nil, p.Value[:n], p.Value[n:], nil)
	if err != nil {
		return azkeys.UnwrapKeyResponse{}, err
	}
	return azkeys.UnwrapKeyResponse{KeyOperationResult: azkeys.KeyOperationResult{Result: pt}}, nil
}

func useFake(t *testing.T) *fakeVault {
	t.Helper()
	f := newFakeVault(t)
	old := NewClient
	NewClient = func(vaultURL string) (API, error) {
		f.vaults = append(f.vaults, vaultURL)
		return f, nil
	}
	clientsMu.Lock()
	clients = map[string]API{}
	clientsMu.Unlock()
	t.Cleanup(func() { NewClient = old })
	return f
}

func TestFilesAreWrappedByKeyVaultAndBoundToTheirRoleAndJob(t *testing.T) {
	fake := useFake(t)
	rec, err := storage.ParseRecipient("azurekeyvault://acme-vault/iamigrate-key")
	require.NoError(t, err)
	ctx := storage.WithCrypto(context.Background(), storage.Crypto{Recipients: []storage.Recipient{rec}, Job: "job-42"})
	path := filepath.Join(t.TempDir(), "users.cmf.jsonl.gz")

	require.NoError(t, storage.WriteFileAs(ctx, path, []byte("hashes"), storage.RoleUsers))

	assert.Equal(t, []string{"https://acme-vault.vault.azure.net"}, fake.vaults)
	assert.Equal(t, "RSA-OAEP-256", string(*fake.wraps[0].Algorithm))
	assert.Len(t, fake.wraps[0].Value, 16+32, "the data key and the digest of its context")

	stored, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(stored), "hashes")
	assert.Contains(t, string(stored), "-> azurekeyvault "+keyURL+"/0123456789abcdef users job-42", "the header names the key version that wrapped")

	got, err := storage.ReadFile(context.Background(), path)
	require.NoError(t, err)
	assert.Equal(t, "hashes", string(got))
	assert.Equal(t, "iamigrate-key/0123456789abcdef", fake.names[len(fake.names)-1], "the unwrap names the version")
}

func TestAWrappedKeyMovedToAnotherRoleIsRefused(t *testing.T) {
	useFake(t)
	rec, err := storage.ParseRecipient("azurekeyvault://acme-vault/iamigrate-key")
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
	assert.Contains(t, err.Error(), "another role or job")
}

func TestAnAgeBreakGlassRecipientReadsWithoutKeyVault(t *testing.T) {
	useFake(t)
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	recs, err := storage.ParseRecipients([]string{"azurekeyvault://acme-vault/iamigrate-key", "age:" + id.Recipient().String()})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "f")
	require.NoError(t, storage.WriteFileAs(storage.WithCrypto(context.Background(), storage.Crypto{Recipients: recs}), path, []byte("x"), storage.RoleReport))

	NewClient = func(string) (API, error) { return nil, assert.AnError }
	clientsMu.Lock()
	clients = map[string]API{}
	clientsMu.Unlock()
	got, err := storage.ReadFile(storage.WithCrypto(context.Background(), storage.Crypto{Identities: []age.Identity{id}}), path)
	require.NoError(t, err)
	assert.Equal(t, "x", string(got))
}

func TestSpecs(t *testing.T) {
	fake := useFake(t)
	for _, spec := range []string{
		"azurekeyvault://acme-vault/key",
		"azurekeyvault://acme-vault/key/0123",
		"azurekeyvault://acme-vault.vault.azure.cn/key",
	} {
		_, err := storage.ParseRecipient(spec)
		require.NoError(t, err, spec)
	}
	assert.Equal(t, []string{"https://acme-vault.vault.azure.net", "https://acme-vault.vault.azure.cn"}, fake.vaults)
	for _, spec := range []string{"azurekeyvault://", "azurekeyvault://acme-vault", "azurekeyvault://acme-vault/a/b/c", "azurekeyvault://v/k?x=1"} {
		_, err := storage.ParseRecipient(spec)
		assert.Error(t, err, spec)
	}
	assert.Contains(t, storage.RecipientSchemes(), "azurekeyvault")
}

type fakeCredential struct{}

func (fakeCredential) GetToken(context.Context, policy.TokenRequestOptions) (azcore.AccessToken, error) {
	return azcore.AccessToken{Token: "lowkey", ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// TestLowkeyVault wraps and unwraps keys through Lowkey Vault, an Azure Key
// Vault emulator, when LOWKEY_VAULT_URL is set (see .docker/lowkey-vault). A
// real vault is checked by hand, as the README describes.
func TestLowkeyVault(t *testing.T) {
	base := os.Getenv("LOWKEY_VAULT_URL")
	if base == "" {
		t.Skip("LOWKEY_VAULT_URL is not set")
	}
	ctx := context.Background()
	opts := &azkeys.ClientOptions{
		ClientOptions:                        azcore.ClientOptions{Transport: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}}, //nolint:gosec // the emulator's self-signed certificate
		DisableChallengeResourceVerification: true,
	}
	admin, err := azkeys.NewClient(base, fakeCredential{}, opts)
	require.NoError(t, err)
	kty, size := azkeys.KeyTypeRSA, int32(2048)
	ops := []*azkeys.KeyOperation{to(azkeys.KeyOperationWrapKey), to(azkeys.KeyOperationUnwrapKey), to(azkeys.KeyOperationEncrypt), to(azkeys.KeyOperationDecrypt)}
	created, err := admin.CreateKey(ctx, "iamigrate-key", azkeys.CreateKeyParameters{Kty: &kty, KeySize: &size, KeyOps: ops}, nil)
	require.NoError(t, err)
	// The emulator wants the key's version; Key Vault itself takes the latest
	// without one.
	version := created.Key.KID.Version()

	old := NewClient
	NewClient = func(vaultURL string) (API, error) { return azkeys.NewClient(vaultURL, fakeCredential{}, opts) }
	clientsMu.Lock()
	clients = map[string]API{}
	clientsMu.Unlock()
	t.Cleanup(func() { NewClient = old })

	host := base[len("https://"):]
	rec, err := storage.ParseRecipient("azurekeyvault://" + host + "/iamigrate-key/" + version)
	require.NoError(t, err)
	cctx := storage.WithCrypto(ctx, storage.Crypto{Recipients: []storage.Recipient{rec}, Job: "job-1"})
	path := filepath.Join(t.TempDir(), "users.cmf.jsonl.gz")
	require.NoError(t, storage.WriteFileAs(cctx, path, []byte("hashes"), storage.RoleUsers))

	got, err := storage.ReadFile(ctx, path)
	require.NoError(t, err)
	assert.Equal(t, "hashes", string(got))
}

func to[T any](v T) *T { return &v }
