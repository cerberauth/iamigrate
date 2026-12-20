package azblob

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	sdk "github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	istorage "github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/iamigrate/pkg/storage/storagetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSchemeIsRegistered(t *testing.T) {
	assert.Contains(t, istorage.Schemes(), "azblob")
}

func TestEncryptionScopeSetsTheScopeOfWrittenBlobs(t *testing.T) {
	q := url.Values{"encryption_scope": {"migration-scope"}, "storage_account": {"acme"}}
	hooks, err := customize(q)
	require.NoError(t, err)
	assert.Equal(t, url.Values{"storage_account": {"acme"}}, q, "the scope is taken out of the bucket's query")

	o := &sdk.UploadStreamOptions{}
	require.NoError(t, hooks.BeforeWrite(func(i any) bool {
		p, ok := i.(**sdk.UploadStreamOptions)
		if ok {
			*p = o
		}
		return ok
	}))
	require.NotNil(t, o.CPKScopeInfo)
	assert.Equal(t, "migration-scope", *o.CPKScopeInfo.EncryptionScope)
	assert.Nil(t, hooks.BeforeRead, "a scope needs nothing to read")

	_, err = customize(url.Values{"encryption_scope": {"bad scope!"}})
	assert.Error(t, err)
}

func TestCustomerProvidedKeyComesFromTheEnvironment(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	t.Setenv(EnvCPK, key)
	hooks, err := customize(url.Values{})
	require.NoError(t, err)

	w := &sdk.UploadStreamOptions{}
	require.NoError(t, hooks.BeforeWrite(func(i any) bool { p, ok := i.(**sdk.UploadStreamOptions); *p = w; return ok }))
	require.NotNil(t, w.CPKInfo)
	assert.Equal(t, key, *w.CPKInfo.EncryptionKey)
	assert.NotEmpty(t, *w.CPKInfo.EncryptionKeySHA256)

	r := &sdk.DownloadStreamOptions{}
	require.NoError(t, hooks.BeforeRead(func(i any) bool { p, ok := i.(**sdk.DownloadStreamOptions); *p = r; return ok }))
	assert.Equal(t, w.CPKInfo, r.CPKInfo, "the key that wrote a blob reads it")

	_, err = customize(url.Values{"encryption_scope": {"scope-a"}})
	assert.ErrorContains(t, err, "mutually exclusive")

	t.Setenv(EnvCPK, "not-a-key")
	_, err = customize(url.Values{})
	assert.ErrorContains(t, err, "256-bit")
}

func TestCredentialsInAzblobURIAreRefused(t *testing.T) {
	_, err := istorage.Open(t.Context(), "azblob://c/users.cmf.jsonl.gz?sv=2024-01-01&sig=abc")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "abc")
}

// Azurite's well-known development account.
const azuriteConnectionString = "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;" +
	"AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;" +
	"BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;"

// TestAzurite runs the storage contract against Azurite:
//
//	docker compose -f .docker/azurite/docker-compose.yml up --wait
//	AZURE_STORAGE_CONNECTION_STRING=UseDevelopmentStorage=true go test ./pkg/storage/azblob/ -run TestAzurite
func TestAzurite(t *testing.T) {
	conn := os.Getenv("AZURE_STORAGE_CONNECTION_STRING")
	if conn == "" {
		t.Skip("AZURE_STORAGE_CONNECTION_STRING is not set")
	}
	container := fmt.Sprintf("storage-%d", time.Now().UnixNano())
	if conn == "UseDevelopmentStorage=true" {
		// The SDK doesn't know the shorthand: spell out Azurite's well-known
		// account.
		conn = azuriteConnectionString
		t.Setenv("AZURE_STORAGE_CONNECTION_STRING", conn)
	}
	client, err := sdk.NewClientFromConnectionString(conn, nil)
	require.NoError(t, err)
	_, err = client.CreateContainer(t.Context(), container, nil)
	require.NoError(t, err)

	storagetest.Run(t, "azblob://"+container+"/exports?localemu=true&protocol=http&domain=127.0.0.1:10000&storage_account=devstoreaccount1")
}
