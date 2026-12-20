package cmf

import (
	"context"
	"io"

	"github.com/cerberauth/iamigrate/pkg/storage"
)

// OpenFile opens the CMF users file at uri, a local path or a storage URI.
// A wildcard in the last path element (users-*.cmf.jsonl.gz) reads every
// matching part, in lexical order, as one stream.
func OpenFile(ctx context.Context, uri string) (*Reader, error) {
	parts, err := storage.Glob(ctx, uri)
	if err != nil {
		return nil, err
	}
	return NewPartsReader(len(parts), partOpener(ctx, parts))
}

// CountFile counts the user records of the file at uri, as OpenFile finds it.
func CountFile(ctx context.Context, uri string) (int, error) {
	parts, err := storage.Glob(ctx, uri)
	if err != nil {
		return 0, err
	}
	return CountUsersParts(len(parts), partOpener(ctx, parts))
}

func partOpener(ctx context.Context, parts []string) func(int) (io.ReadCloser, error) {
	return func(i int) (io.ReadCloser, error) {
		rc, err := storage.Open(ctx, parts[i])
		if err != nil {
			return nil, err
		}
		return rc, nil
	}
}
