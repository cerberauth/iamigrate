package flatfile_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/flatfile"
	"github.com/stretchr/testify/require"
)

func TestExportReadsGzippedPartsInLexicalOrder(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, err := gz.Write([]byte(content))
		require.NoError(t, err)
		require.NoError(t, gz.Close())
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), buf.Bytes(), 0o600))
	}
	write("users-2.csv.gz", "source_id,email\nu3,c@example.com\n")
	write("users-1.csv.gz", "source_id,email\nu1,a@example.com\nu2,b@example.com\n")

	var out bytes.Buffer
	w := cmf.NewWriter(&out)
	manifest, err := flatfile.New().Export(context.Background(), w, flatfile.ExportOptions{
		Path: filepath.Join(dir, "users-*.csv.gz"), Format: flatfile.FormatCSV,
	})
	require.NoError(t, err)
	require.NoError(t, w.Close())
	require.Equal(t, 3, manifest.RecordCount)

	r, err := cmf.NewReader(&out)
	require.NoError(t, err)
	var ids []string
	for {
		u, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		ids = append(ids, u.SourceID)
	}
	require.Equal(t, []string{"u1", "u2", "u3"}, ids)
}
