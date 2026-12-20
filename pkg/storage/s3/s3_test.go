package s3_test

import (
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/storage"
	_ "github.com/cerberauth/iamigrate/pkg/storage/s3"
	"github.com/cerberauth/iamigrate/pkg/storage/storagetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSchemeIsRegistered(t *testing.T) {
	assert.Contains(t, storage.Schemes(), "s3")
}

func TestCredentialsInS3URIAreRefused(t *testing.T) {
	for _, uri := range []string{
		"s3://AKIA:secret@bucket/users.cmf.jsonl.gz",
		"s3://bucket/users.cmf.jsonl.gz?X-Amz-Signature=abc&X-Amz-Credential=x",
	} {
		_, err := storage.Open(t.Context(), uri)
		require.Error(t, err, uri)
		assert.NotContains(t, err.Error(), "AKIA")
	}
}

// TestMinIO runs the storage contract against a disposable MinIO:
//
//	docker compose -f .docker/minio/docker-compose.yml up --wait
//	IAMIGRATE_TEST_S3_ENDPOINT=http://127.0.0.1:9000 AWS_ACCESS_KEY_ID=iamigrate AWS_SECRET_ACCESS_KEY=iamigrate-secret \
//	  go test ./pkg/storage/s3/ -run TestMinIO
func TestMinIO(t *testing.T) {
	endpoint := os.Getenv("IAMIGRATE_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("IAMIGRATE_TEST_S3_ENDPOINT is not set")
	}
	q := url.Values{"endpoint": {endpoint}, "use_path_style": {"true"}, "region": {"us-east-1"}}
	storagetest.Run(t, fmt.Sprintf("s3://iamigrate-jobs/storage-%d?%s", time.Now().UnixNano(), q.Encode()))
}

// The server-side encryption options of the URI reach the bucket.
func TestServerSideEncryptionOptionsArePassedThrough(t *testing.T) {
	_, err := storage.Open(t.Context(), "s3://bucket/users.cmf.jsonl.gz?region=eu-west-1&ssetype=bogus")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ssetype")
}
