package storage_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLocalRoundTrip(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for _, uri := range []string{filepath.Join(dir, "a.txt"), "file://" + filepath.ToSlash(filepath.Join(dir, "b.txt"))} {
		require.NoError(t, storage.WriteFile(ctx, uri, []byte("hello")))
		b, err := storage.ReadFile(ctx, uri)
		require.NoError(t, err)
		assert.Equal(t, "hello", string(b))
	}
}

func TestWriteIsInvisibleUntilCommit(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "users.cmf.jsonl")
	require.NoError(t, os.WriteFile(p, []byte("old"), 0o600))

	w, err := storage.Create(ctx, p)
	require.NoError(t, err)
	_, err = w.Write([]byte("partial"))
	require.NoError(t, err)
	b, _ := os.ReadFile(p)
	assert.Equal(t, "old", string(b), "a pending write must not touch the destination")

	require.NoError(t, w.Close()) // failed run: discarded
	b, _ = os.ReadFile(p)
	assert.Equal(t, "old", string(b))
	entries, _ := os.ReadDir(filepath.Dir(p))
	assert.Len(t, entries, 1, "no temporary file is left behind")

	w, err = storage.Create(ctx, p)
	require.NoError(t, err)
	_, _ = w.Write([]byte("new"))
	require.NoError(t, w.Commit())
	require.NoError(t, w.Close())
	b, _ = os.ReadFile(p)
	assert.Equal(t, "new", string(b))
}

func TestCreateNewFileHasPrivateMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x")
	require.NoError(t, storage.WriteFile(context.Background(), p, []byte("x")))
	fi, err := os.Stat(p)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
}

func TestUnknownSchemeListsRegistered(t *testing.T) {
	_, err := storage.Open(context.Background(), "ftp://host/file")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"ftp"`)
	assert.Contains(t, err.Error(), "file")
	assert.Contains(t, err.Error(), "https")
}

func TestCredentialsInURIAreRejected(t *testing.T) {
	for _, uri := range []string{
		"https://user:pass@example.com/users.cmf.jsonl",
		"https://example.com/users.cmf.jsonl?X-Amz-Signature=abc",
		"https://example.com/users.cmf.jsonl?sig=abc&sv=2020",
		"https://example.com/users.cmf.jsonl?X-Goog-Signature=abc",
		"https://example.com/users.cmf.jsonl?token=abc",
	} {
		_, err := storage.Open(context.Background(), uri)
		require.Error(t, err, uri)
		assert.NotContains(t, err.Error(), "abc", "the secret must not be echoed")
		assert.NotContains(t, err.Error(), "pass@")
	}
}

func TestHTTPSIsReadOnly(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, "remote")
	}))
	defer srv.Close()
	// The test server's certificate isn't trusted by the default client.
	storage.SetHTTPSClientForTest(t, srv.Client())

	b, err := storage.ReadFile(context.Background(), srv.URL+"/users.csv")
	require.NoError(t, err)
	assert.Equal(t, "remote", string(b))

	_, err = storage.Open(context.Background(), srv.URL+"/missing")
	assert.ErrorIs(t, err, os.ErrNotExist)

	_, err = storage.Create(context.Background(), srv.URL+"/users.csv")
	assert.ErrorIs(t, err, storage.ErrReadOnly)

	_, err = storage.Glob(context.Background(), srv.URL+"/users-*.csv")
	assert.ErrorIs(t, err, storage.ErrNotSupported)

	_, err = storage.Open(context.Background(), "http://example.com/users.csv")
	require.Error(t, err, "plain http isn't registered")
}

func TestSiblingAndJoin(t *testing.T) {
	assert.Equal(t, "s3://b/exports/organizations.cmf.jsonl", storage.Sibling("s3://b/exports/users.cmf.jsonl.gz", "organizations.cmf.jsonl"))
	assert.Equal(t, "s3://b/organizations.cmf.jsonl", storage.Sibling("s3://b/users.cmf.jsonl.gz", "organizations.cmf.jsonl"))
	assert.Equal(t, "s3://b/exports/o.jsonl?region=eu-west-1", storage.Sibling("s3://b/exports/u.gz?region=eu-west-1", "o.jsonl"))
	assert.Equal(t, filepath.Join("out", "manifest.json"), storage.Sibling(filepath.Join("out", "users.cmf.jsonl.gz"), "manifest.json"))
	assert.Equal(t, "gs://b/out/users.gz", storage.Join("gs://b/out/", "users.gz"))
	assert.Equal(t, "gs://b/users.gz", storage.Join("gs://b", "users.gz"))
	assert.Equal(t, "users.gz", storage.Base("s3://b/x/users.gz?region=r"))
}

func TestGlobIsLexicalAndLocal(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for _, n := range []string{"users-10.csv.gz", "users-02.csv.gz", "users-01.csv.gz", "other.csv", "users-01.csv.gz.part"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), nil, 0o600))
	}
	got, err := storage.Glob(ctx, filepath.Join(dir, "users-*.csv.gz"))
	require.NoError(t, err)
	var names []string
	for _, g := range got {
		names = append(names, filepath.Base(g))
	}
	assert.Equal(t, []string{"users-01.csv.gz", "users-02.csv.gz", "users-10.csv.gz"}, names)

	got, err = storage.Glob(ctx, filepath.Join(dir, "other.csv"))
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join(dir, "other.csv")}, got)

	_, err = storage.Glob(ctx, filepath.Join(dir, "nothing-*"))
	assert.ErrorIs(t, err, storage.ErrNotExist)

	_, err = storage.Glob(ctx, filepath.Join(dir, "*", "users-*.csv"))
	require.Error(t, err)
}

func TestMkdirAllAndExists(t *testing.T) {
	ctx := context.Background()
	d := filepath.Join(t.TempDir(), "a", "b")
	require.NoError(t, storage.MkdirAll(ctx, d))
	ok, err := storage.Exists(ctx, filepath.Join(d, "f"))
	require.NoError(t, err)
	assert.False(t, ok)
	require.NoError(t, storage.WriteFile(ctx, filepath.Join(d, "f"), nil))
	ok, err = storage.Exists(ctx, filepath.Join(d, "f"))
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestSumWriter(t *testing.T) {
	ctx := context.Background()
	w, err := storage.Create(ctx, filepath.Join(t.TempDir(), "f"))
	require.NoError(t, err)
	defer w.Close()
	sw := storage.WithSHA256(w)
	_, _ = sw.Write([]byte("abc"))
	assert.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sw.SHA256())
	require.NoError(t, sw.Commit())
}

func TestRedact(t *testing.T) {
	assert.Equal(t, "s3://b/k", storage.Redact("s3://u:p@b/k?sig=1"))
	assert.Equal(t, "/tmp/x?y", storage.Redact("/tmp/x?y"))
	assert.False(t, strings.Contains(storage.Redact("https://h/p?token=zzz"), "zzz"))
}
