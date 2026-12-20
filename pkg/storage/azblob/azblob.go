// Package azblob registers the azblob:// storage scheme, for Azure Blob
// Storage.
//
//	azblob://container/exports/users.cmf.jsonl.gz?storage_account=acme
//
// Credentials come from DefaultAzureCredential: environment variables
// (AZURE_CLIENT_ID, AZURE_TENANT_ID, ...), workload identity, managed identity
// and the Azure CLI (or, when set, $AZURE_STORAGE_KEY, $AZURE_STORAGE_SAS_TOKEN
// or $AZURE_STORAGE_CONNECTION_STRING). They never go in the URI. Options go in its query string:
//
//	storage_account   the storage account (else $AZURE_STORAGE_ACCOUNT)
//	domain            the blob service domain of a sovereign cloud
//	protocol, localemu  for an emulator: localemu=true&protocol=http&domain=127.0.0.1:10000&storage_account=devstoreaccount1
//	encryption_scope  the encryption scope written blobs are encrypted with
//
// A customer-provided key is read from $AZURE_STORAGE_CPK (the base64 of a
// 256-bit key, never from the URI), and used for every blob written and read.
//
// Large files are uploaded as a block blob, in staged 16 MiB blocks.
package azblob

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"

	sdk "github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/cerberauth/iamigrate/pkg/storage/blobstore"
	_ "gocloud.dev/blob/azureblob" // the azblob bucket opener
)

// Scheme is the URI scheme this package registers.
const Scheme = "azblob"

// Names of the query parameter and environment variable of the encryption
// options.
const (
	encryptionScopeParam = "encryption_scope"
	// EnvCPK holds the base64 of a customer-provided 256-bit key.
	EnvCPK = "AZURE_STORAGE_CPK"
)

var scopeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{1,61}[A-Za-z0-9]$`)

func init() { blobstore.Register(Scheme, customize) }

// customize reads the encryption scope from the URI and the customer-provided
// key from the environment.
func customize(q url.Values) (blobstore.Hooks, error) {
	var hooks blobstore.Hooks
	var scope *blob.CPKScopeInfo
	if v := q.Get(encryptionScopeParam); v != "" {
		q.Del(encryptionScopeParam)
		if !scopeName.MatchString(v) {
			return hooks, fmt.Errorf("%q: %q is not an encryption scope name", encryptionScopeParam, v)
		}
		scope = &blob.CPKScopeInfo{EncryptionScope: &v}
	}
	cpk, err := cpkFromEnv()
	if err != nil {
		return hooks, err
	}
	if scope != nil && cpk != nil {
		return hooks, fmt.Errorf("%q and $%s are mutually exclusive", encryptionScopeParam, EnvCPK)
	}
	hooks.BeforeWrite = func(asFunc func(any) bool) error {
		var o *sdk.UploadStreamOptions
		if !asFunc(&o) {
			return errors.New("the bucket's writer can't be configured")
		}
		o.CPKScopeInfo, o.CPKInfo = scope, cpk
		return nil
	}
	if cpk != nil {
		hooks.BeforeRead = func(asFunc func(any) bool) error {
			var o *sdk.DownloadStreamOptions
			if !asFunc(&o) {
				return errors.New("the bucket's reader can't be configured")
			}
			o.CPKInfo = cpk
			return nil
		}
	}
	return hooks, nil
}

// cpkFromEnv returns the customer-provided key of $AZURE_STORAGE_CPK, nil if
// it is unset.
func cpkFromEnv() (*blob.CPKInfo, error) {
	v := os.Getenv(EnvCPK)
	if v == "" {
		return nil, nil
	}
	key, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("$%s must be the base64 of a 256-bit key", EnvCPK)
	}
	sum := sha256.Sum256(key)
	sumB64 := base64.StdEncoding.EncodeToString(sum[:])
	algo := blob.EncryptionAlgorithmTypeAES256
	return &blob.CPKInfo{EncryptionKey: &v, EncryptionKeySHA256: &sumB64, EncryptionAlgorithm: &algo}, nil
}
