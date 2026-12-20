package gs

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/storage"
	istorage "github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/iamigrate/pkg/storage/storagetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const key = "projects/p/locations/europe-west1/keyRings/r/cryptoKeys/k"

func TestSchemeIsRegistered(t *testing.T) {
	assert.Contains(t, istorage.Schemes(), "gs")
}

func TestKMSKeySetsTheCMEKOfWrittenObjects(t *testing.T) {
	before, err := kmsKey(key)
	require.NoError(t, err)
	w := &storage.Writer{}
	require.NoError(t, before(func(i any) bool {
		p, ok := i.(**storage.Writer)
		if ok {
			*p = w
		}
		return ok
	}))
	assert.Equal(t, key, w.KMSKeyName)

	_, err = kmsKey("my-key")
	assert.Error(t, err)
}

func TestCredentialsInGSURIAreRefused(t *testing.T) {
	_, err := istorage.Open(t.Context(), "gs://bucket/users.cmf.jsonl.gz?X-Goog-Signature=abc")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "abc")
}

// TestFakeGCS runs the storage contract against fake-gcs-server:
//
//	docker compose -f .docker/fake-gcs/docker-compose.yml up --wait
//	STORAGE_EMULATOR_HOST=127.0.0.1:4443 go test ./pkg/storage/gs/ -run TestFakeGCS
func TestFakeGCS(t *testing.T) {
	host := os.Getenv("STORAGE_EMULATOR_HOST")
	if host == "" {
		t.Skip("STORAGE_EMULATOR_HOST is not set")
	}
	bucket := fmt.Sprintf("storage-%d", time.Now().UnixNano())
	if !strings.Contains(host, "://") {
		host = "http://" + host
	}
	resp, err := http.Post(host+"/storage/v1/b?project=iamigrate", "application/json", bytes.NewBufferString(`{"name":"`+bucket+`"}`))
	require.NoError(t, err)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	storagetest.Run(t, "gs://"+bucket+"/exports")

	// A CMEK option is taken out of the URI before it reaches the bucket.
	uri := "gs://" + bucket + "/cmek.txt?kms_key=" + key
	require.NoError(t, istorage.WriteFile(t.Context(), uri, []byte("x")))
	b, err := istorage.ReadFile(t.Context(), uri)
	require.NoError(t, err)
	assert.Equal(t, "x", string(b))
}
