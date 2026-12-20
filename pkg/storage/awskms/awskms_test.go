package awskms

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const keyARN = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

// fakeKMS wraps keys with AES-GCM under one secret, binding the encryption
// context as additional data, as KMS does. It records the regions it was
// made for.
type fakeKMS struct {
	aead cipher.AEAD
	seen []map[string]string
}

func newFakeKMS(t *testing.T) *fakeKMS {
	t.Helper()
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	b, err := aes.NewCipher(k)
	require.NoError(t, err)
	g, err := cipher.NewGCM(b)
	require.NoError(t, err)
	return &fakeKMS{aead: g}
}

func ctxBytes(m map[string]string) []byte {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var pairs [][2]string
	for _, k := range keys {
		pairs = append(pairs, [2]string{k, m[k]})
	}
	b, _ := json.Marshal(pairs)
	return b
}

func (f *fakeKMS) Encrypt(_ context.Context, in *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
	f.seen = append(f.seen, in.EncryptionContext)
	nonce := make([]byte, f.aead.NonceSize())
	_, _ = rand.Read(nonce)
	ct := f.aead.Seal(nonce, nonce, in.Plaintext, ctxBytes(in.EncryptionContext))
	return &kms.EncryptOutput{KeyId: aws.String(keyARN), CiphertextBlob: ct}, nil
}

func (f *fakeKMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	n := f.aead.NonceSize()
	if len(in.CiphertextBlob) < n {
		return nil, errors.New("short")
	}
	pt, err := f.aead.Open(nil, in.CiphertextBlob[:n], in.CiphertextBlob[n:], ctxBytes(in.EncryptionContext))
	if err != nil {
		return nil, errors.New("InvalidCiphertextException")
	}
	return &kms.DecryptOutput{Plaintext: pt}, nil
}

// useFake makes every KMS client the fake, recording the regions asked for.
func useFake(t *testing.T) (*fakeKMS, *[]string) {
	t.Helper()
	f := newFakeKMS(t)
	var regions []string
	old := NewClient
	NewClient = func(_ context.Context, region string) (API, error) {
		regions = append(regions, region)
		return f, nil
	}
	clientsMu.Lock()
	clients = map[string]API{}
	clientsMu.Unlock()
	t.Cleanup(func() { NewClient = old })
	return f, &regions
}

func TestFilesAreWrappedByKMSAndBoundToTheirRoleAndJob(t *testing.T) {
	fake, _ := useFake(t)
	rec, err := storage.ParseRecipient("awskms://alias/iamigrate")
	require.NoError(t, err)
	ctx := storage.WithCrypto(context.Background(), storage.Crypto{Recipients: []storage.Recipient{rec}, Job: "job-42"})
	path := filepath.Join(t.TempDir(), "users.cmf.jsonl.gz")

	require.NoError(t, storage.WriteFileAs(ctx, path, []byte("hashes"), storage.RoleUsers))

	require.Len(t, fake.seen, 1)
	assert.Equal(t, map[string]string{"iamigrate:role": "users", "iamigrate:job": "job-42"}, fake.seen[0])

	stored, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(stored), "hashes")
	assert.Contains(t, string(stored), "-> awskms "+keyARN+" users job-42", "the header names the key by ARN, and what it is bound to")

	// Reading needs no flag: the header names the key.
	got, err := storage.ReadFile(context.Background(), path)
	require.NoError(t, err)
	assert.Equal(t, "hashes", string(got))

	// A different role is a different wrap.
	require.NoError(t, storage.WriteFileAs(ctx, path, []byte("pw"), storage.RolePasswords))
	assert.Equal(t, "passwords", fake.seen[1]["iamigrate:role"])
}

func TestAWrappedKeyMovedToAnotherRoleIsRefused(t *testing.T) {
	useFake(t)
	rec, err := storage.ParseRecipient("awskms://alias/iamigrate")
	require.NoError(t, err)
	ctx := storage.WithCrypto(context.Background(), storage.Crypto{Recipients: []storage.Recipient{rec}})
	path := filepath.Join(t.TempDir(), "f")
	require.NoError(t, storage.WriteFileAs(ctx, path, []byte("x"), storage.RoleUsers))

	// Rewriting the role in the header (and so what KMS is asked to unwrap
	// under) breaks it: KMS fails the unwrap, and so would age's header MAC.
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
	recs, err := storage.ParseRecipients([]string{"awskms://alias/iamigrate", "age:" + id.Recipient().String()})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "f")
	require.NoError(t, storage.WriteFileAs(storage.WithCrypto(context.Background(), storage.Crypto{Recipients: recs}), path, []byte("x"), storage.RoleReport))

	// KMS is gone (its access is denied): the age identity still reads it.
	NewClient = func(context.Context, string) (API, error) { return nil, errors.New("no access to KMS") }
	clientsMu.Lock()
	clients = map[string]API{}
	clientsMu.Unlock()
	got, err := storage.ReadFile(storage.WithCrypto(context.Background(), storage.Crypto{Identities: []age.Identity{id}}), path)
	require.NoError(t, err)
	assert.Equal(t, "x", string(got))
}

func TestRegionComesFromTheARNOtherwiseTheSpec(t *testing.T) {
	_, regions := useFake(t)
	_, err := storage.ParseRecipient("awskms://" + keyARN)
	require.NoError(t, err)
	_, err = storage.ParseRecipient("awskms://alias/iamigrate?region=us-east-2")
	require.NoError(t, err)
	_, err = storage.ParseRecipient("awskms://alias/other")
	require.NoError(t, err)
	assert.Equal(t, []string{"eu-west-1", "us-east-2", ""}, *regions)
}

func TestBadSpecs(t *testing.T) {
	for _, spec := range []string{"awskms://", "awskms://alias/x?endpoint=http://evil"} {
		_, err := storage.ParseRecipient(spec)
		assert.Error(t, err, spec)
	}
}

func TestSchemeIsListed(t *testing.T) {
	assert.Contains(t, storage.RecipientSchemes(), "awskms")
}
