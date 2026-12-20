// Package gs registers the gs:// storage scheme, for Google Cloud Storage.
//
//	gs://bucket/exports/users.cmf.jsonl.gz
//
// Credentials are Application Default Credentials: GOOGLE_APPLICATION_CREDENTIALS,
// Workload Identity, the metadata server, or `gcloud auth application-default
// login`. They never go in the URI. With STORAGE_EMULATOR_HOST set, requests go
// to that emulator (fake-gcs-server, as host:port) instead. Options go in the query string:
//
//	kms_key   the customer-managed encryption key (CMEK) written objects are
//	          encrypted with: projects/P/locations/L/keyRings/R/cryptoKeys/K
//	anonymous "true" for an unauthenticated client (a public bucket)
//
// Large files are uploaded in resumable 16 MiB chunks.
package gs

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"cloud.google.com/go/storage"
	"github.com/cerberauth/iamigrate/pkg/storage/blobstore"
	_ "gocloud.dev/blob/gcsblob" // the gs bucket opener
)

// Scheme is the URI scheme this package registers.
const Scheme = "gs"

// kmsKeyParam is the query parameter naming the CMEK of written objects.
const kmsKeyParam = "kms_key"

var kmsKeyName = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+(/cryptoKeyVersions/[^/]+)?$`)

func init() { blobstore.Register(Scheme, customize) }

// customize reads the CMEK of written objects from the URI.
func customize(q url.Values) (blobstore.Hooks, error) {
	v := q.Get(kmsKeyParam)
	if v == "" {
		return blobstore.Hooks{}, nil
	}
	q.Del(kmsKeyParam)
	before, err := kmsKey(v)
	if err != nil {
		return blobstore.Hooks{}, fmt.Errorf("%q: %w", kmsKeyParam, err)
	}
	return blobstore.Hooks{BeforeWrite: before}, nil
}

// kmsKey sets the CMEK of the objects written.
func kmsKey(value string) (func(asFunc func(any) bool) error, error) {
	if !kmsKeyName.MatchString(value) {
		return nil, errors.New("want projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>")
	}
	return func(asFunc func(any) bool) error {
		var w *storage.Writer
		if !asFunc(&w) {
			return errors.New("the bucket's writer can't be configured")
		}
		w.KMSKeyName = value
		return nil
	}, nil
}
