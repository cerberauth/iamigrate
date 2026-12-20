// Package storagetest holds the contract every storage backend meets, to run
// against it from its own tests.
package storagetest

import (
	"context"
	"io"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Run checks a storage backend through the storage package: base is a URI of
// a directory (prefix) it can write under, with nothing at the names the
// checks use.
func Run(t *testing.T, base string) {
	t.Helper()
	ctx := context.Background()

	t.Run("write is visible only once committed", func(t *testing.T) {
		uri := storage.Join(base, "commit.txt")
		w, err := storage.Create(ctx, uri)
		require.NoError(t, err)
		_, err = w.Write([]byte("hello"))
		require.NoError(t, err)
		ok, err := storage.Exists(ctx, uri)
		require.NoError(t, err)
		assert.False(t, ok, "an object must not appear before Commit")
		require.NoError(t, w.Commit())
		require.NoError(t, w.Close())

		b, err := storage.ReadFile(ctx, uri)
		require.NoError(t, err)
		assert.Equal(t, "hello", string(b))
	})

	t.Run("a writer closed without commit leaves nothing", func(t *testing.T) {
		uri := storage.Join(base, "aborted.txt")
		w, err := storage.Create(ctx, uri)
		require.NoError(t, err)
		_, _ = w.Write([]byte("partial"))
		require.NoError(t, w.Close())
		ok, err := storage.Exists(ctx, uri)
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("an abort keeps the previous object", func(t *testing.T) {
		uri := storage.Join(base, "replace.txt")
		require.NoError(t, storage.WriteFile(ctx, uri, []byte("old")))
		w, err := storage.Create(ctx, uri)
		require.NoError(t, err)
		_, _ = w.Write([]byte("new"))
		require.NoError(t, w.Close())
		b, err := storage.ReadFile(ctx, uri)
		require.NoError(t, err)
		assert.Equal(t, "old", string(b))
	})

	t.Run("missing object", func(t *testing.T) {
		_, err := storage.Open(ctx, storage.Join(base, "missing.txt"))
		assert.ErrorIs(t, err, storage.ErrNotExist)
	})

	t.Run("a large file streams in parts", func(t *testing.T) {
		uri := storage.Join(base, "large.bin")
		w, err := storage.Create(ctx, uri)
		require.NoError(t, err)
		chunk := make([]byte, 1<<20)
		for i := range chunk {
			chunk[i] = byte(i)
		}
		const mib = 40 // more than two 16 MiB parts
		for i := 0; i < mib; i++ {
			_, err := w.Write(chunk)
			require.NoError(t, err)
		}
		require.NoError(t, w.Commit())
		r, err := storage.Open(ctx, uri)
		require.NoError(t, err)
		defer r.Close()
		n, err := io.Copy(io.Discard, r)
		require.NoError(t, err)
		assert.EqualValues(t, mib<<20, n)
	})

	t.Run("glob lists a prefix in lexical order", func(t *testing.T) {
		dir := storage.Join(base, "parts")
		for _, n := range []string{"users-10.csv", "users-02.csv", "users-01.csv", "other.csv"} {
			require.NoError(t, storage.WriteFile(ctx, storage.Join(dir, n), []byte(n)))
		}
		require.NoError(t, storage.WriteFile(ctx, storage.Join(dir, "nested", "users-03.csv"), nil))
		got, err := storage.Glob(ctx, storage.Join(dir, "users-*.csv"))
		require.NoError(t, err)
		var names []string
		for _, g := range got {
			names = append(names, storage.Base(g))
		}
		assert.Equal(t, []string{"users-01.csv", "users-02.csv", "users-10.csv"}, names)

		_, err = storage.Glob(ctx, storage.Join(dir, "nothing-*"))
		assert.ErrorIs(t, err, storage.ErrNotExist)
	})
}
