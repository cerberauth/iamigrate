package blobstore_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/storage/blobstore"
	"github.com/cerberauth/iamigrate/pkg/storage/storagetest"
	_ "gocloud.dev/blob/memblob"
)

func init() { blobstore.Register("mem", nil) }

func TestBlobStoreContract(t *testing.T) {
	storagetest.Run(t, "mem://bucket/exports")
}
