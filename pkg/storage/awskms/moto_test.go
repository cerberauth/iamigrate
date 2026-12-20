package awskms

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMoto wraps and unwraps keys through moto, an AWS emulator, when
// AWS_ENDPOINT_URL_KMS is set (see .docker/moto). It proves the wire
// contract against a second implementation: a real AWS account is checked by
// hand, as the README describes.
//
//	docker compose -f .docker/moto/docker-compose.yml up --wait
//	AWS_ENDPOINT_URL_KMS=http://127.0.0.1:15000 AWS_REGION=eu-west-1 AWS_ACCESS_KEY_ID=x AWS_SECRET_ACCESS_KEY=x \
//	  go test ./pkg/storage/awskms/ -run TestMoto
func TestMoto(t *testing.T) {
	if os.Getenv("AWS_ENDPOINT_URL_KMS") == "" {
		t.Skip("AWS_ENDPOINT_URL_KMS is not set")
	}
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	require.NoError(t, err)
	created, err := kms.NewFromConfig(cfg).CreateKey(ctx, &kms.CreateKeyInput{})
	require.NoError(t, err)
	keyID := aws.ToString(created.KeyMetadata.KeyId)

	rec, err := storage.ParseRecipient("awskms://" + keyID)
	require.NoError(t, err)
	cctx := storage.WithCrypto(ctx, storage.Crypto{Recipients: []storage.Recipient{rec}, Job: "job-1"})
	path := filepath.Join(t.TempDir(), "users.cmf.jsonl.gz")
	require.NoError(t, storage.WriteFileAs(cctx, path, []byte("hashes"), storage.RoleUsers))

	got, err := storage.ReadFile(ctx, path)
	require.NoError(t, err)
	assert.Equal(t, "hashes", string(got))

	stored, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.NotContains(t, string(stored), "hashes")

	// KMS refuses to unwrap a key under another encryption context.
	c := kms.NewFromConfig(cfg)
	enc, err := c.Encrypt(ctx, &kms.EncryptInput{KeyId: &keyID, Plaintext: []byte("k"), EncryptionContext: map[string]string{"iamigrate:role": "users"}})
	require.NoError(t, err)
	_, err = c.Decrypt(ctx, &kms.DecryptInput{CiphertextBlob: enc.CiphertextBlob, EncryptionContext: map[string]string{"iamigrate:role": "report"}})
	assert.Error(t, err)
}
