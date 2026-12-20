// Package blobstore is a storage backend over any gocloud.dev/blob bucket,
// shared by the object-store schemes (s3://, gs://, azblob://).
//
// A URI names its bucket in the host and the object in the path:
// s3://bucket/exports/users.cmf.jsonl.gz. Its query string carries the
// bucket's options, as gocloud.dev documents them for the scheme (region,
// endpoint, server-side encryption, ...); credentials never do.
package blobstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"

	"github.com/cerberauth/iamigrate/pkg/storage"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"
)

// partSize is the size of the parts large files are uploaded in: multipart
// uploads for S3, staged blocks for Azure, resumable chunks for GCS.
const partSize = 16 << 20

// Backend is a storage.Backend over the buckets of one gocloud.dev scheme.
type Backend struct {
	scheme string

	mu      sync.Mutex
	buckets map[string]*blob.Bucket
}

// New returns the backend of scheme, which must be one gocloud.dev's default
// URL mux can open (its package imported for side effects).
func New(scheme string) *Backend {
	return &Backend{scheme: scheme, buckets: map[string]*blob.Bucket{}}
}

// Register registers a backend of scheme with the storage package.
func Register(scheme string) { storage.Register(scheme, New(scheme)) }

// bucket opens the bucket u names, once per distinct bucket URL.
func (b *Backend) bucket(ctx context.Context, u *url.URL) (*blob.Bucket, string, error) {
	if u.Host == "" {
		return nil, "", fmt.Errorf("storage: %s URI %q names no bucket", b.scheme, storage.Redact(u.String()))
	}
	bu := url.URL{Scheme: b.scheme, Host: u.Host, RawQuery: u.RawQuery}
	b.mu.Lock()
	defer b.mu.Unlock()
	bkt, ok := b.buckets[bu.String()]
	if !ok {
		var err error
		if bkt, err = blob.OpenBucket(ctx, bu.String()); err != nil {
			return nil, "", fmt.Errorf("storage: opening %s bucket %q: %w", b.scheme, u.Host, err)
		}
		b.buckets[bu.String()] = bkt
	}
	return bkt, strings.TrimPrefix(u.Path, "/"), nil
}

// Open implements storage.Backend.
func (b *Backend) Open(ctx context.Context, u *url.URL) (io.ReadCloser, error) {
	bkt, key, err := b.bucket(ctx, u)
	if err != nil {
		return nil, err
	}
	if key == "" {
		return nil, fmt.Errorf("storage: %s URI %q names no object", b.scheme, storage.Redact(u.String()))
	}
	r, err := bkt.NewReader(ctx, key, nil)
	if err != nil {
		return nil, wrap(b.scheme, u, err)
	}
	return r, nil
}

// Create implements storage.Backend. The object appears when Commit
// succeeds; a writer closed before that aborts the upload.
func (b *Backend) Create(ctx context.Context, u *url.URL) (storage.Writer, error) {
	bkt, key, err := b.bucket(ctx, u)
	if err != nil {
		return nil, err
	}
	if key == "" {
		return nil, fmt.Errorf("storage: %s URI %q names no object", b.scheme, storage.Redact(u.String()))
	}
	// Canceling the context aborts the upload, which is how a writer is
	// discarded.
	wctx, cancel := context.WithCancel(ctx)
	w, err := bkt.NewWriter(wctx, key, &blob.WriterOptions{BufferSize: partSize})
	if err != nil {
		cancel()
		return nil, wrap(b.scheme, u, err)
	}
	return &writer{w: w, cancel: cancel, scheme: b.scheme, u: u}, nil
}

// List implements storage.Backend: the objects directly under the prefix u.
func (b *Backend) List(ctx context.Context, u *url.URL) ([]string, error) {
	bkt, prefix, err := b.bucket(ctx, u)
	if err != nil {
		return nil, err
	}
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	var names []string
	it := bkt.List(&blob.ListOptions{Prefix: prefix, Delimiter: "/"})
	for {
		obj, err := it.Next(ctx)
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, wrap(b.scheme, u, err)
		}
		if !obj.IsDir {
			names = append(names, strings.TrimPrefix(obj.Key, prefix))
		}
	}
}

type writer struct {
	w      *blob.Writer
	cancel context.CancelFunc
	scheme string
	u      *url.URL
	done   bool
}

func (w *writer) Write(p []byte) (int, error) { return w.w.Write(p) }

func (w *writer) Commit() error {
	if w.done {
		return nil
	}
	w.done = true
	defer w.cancel()
	if err := w.w.Close(); err != nil {
		return wrap(w.scheme, w.u, err)
	}
	return nil
}

func (w *writer) Close() error {
	if w.done {
		return nil
	}
	w.done = true
	w.cancel()
	_ = w.w.Close() // aborted by the canceled context
	return nil
}

// wrap adds the object's URI to err, mapping "not found" to
// storage.ErrNotExist.
func wrap(scheme string, u *url.URL, err error) error {
	where := storage.Redact(u.String())
	if gcerrors.Code(err) == gcerrors.NotFound {
		return fmt.Errorf("storage: %s: %w", where, storage.ErrNotExist)
	}
	return fmt.Errorf("storage: %s %s: %w", scheme, where, err)
}
