package storage

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func init() { Register("file", local{}) }

// local is the backend of plain paths and file:// URIs.
type local struct{}

// localPath returns the file path of a file:// URL.
func localPath(u *url.URL) (string, error) {
	if u.Host != "" && u.Host != "localhost" {
		return "", fmt.Errorf("storage: file:// URI with host %q; use file:///absolute/path", u.Host)
	}
	p := u.Path
	if runtime.GOOS == "windows" && len(p) > 2 && p[0] == '/' && p[2] == ':' {
		p = p[1:] // file:///C:/dir
	}
	return filepath.FromSlash(p), nil
}

func (local) Open(_ context.Context, u *url.URL) (io.ReadCloser, error) {
	p, err := localPath(u)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (local) Create(_ context.Context, u *url.URL) (Writer, error) {
	p, err := localPath(u)
	if err != nil {
		return nil, err
	}
	// Like an object store, a file can be written under a directory that
	// doesn't exist yet.
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".*.part")
	if err != nil {
		return nil, err
	}
	return &localWriter{File: tmp, dest: p}, nil
}

func (local) List(_ context.Context, u *url.URL) ([]string, error) {
	p, err := localPath(u)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() || e.Type()&fs.ModeSymlink != 0 {
			if !strings.HasSuffix(e.Name(), ".part") {
				names = append(names, e.Name())
			}
		}
	}
	return names, nil
}

func (local) MkdirAll(_ context.Context, u *url.URL) error {
	p, err := localPath(u)
	if err != nil {
		return err
	}
	return os.MkdirAll(p, 0o755)
}

// localWriter writes to a temporary file beside its destination, renamed over
// it on Commit.
type localWriter struct {
	*os.File
	dest string
	done bool
}

func (w *localWriter) Commit() error {
	if w.done {
		return nil
	}
	if err := w.File.Close(); err != nil {
		os.Remove(w.Name())
		w.done = true
		return err
	}
	w.done = true
	if err := os.Rename(w.Name(), w.dest); err != nil {
		os.Remove(w.Name())
		return err
	}
	return nil
}

func (w *localWriter) Close() error {
	if w.done {
		return nil
	}
	w.done = true
	err := w.File.Close()
	os.Remove(w.Name())
	return err
}
