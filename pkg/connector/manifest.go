package connector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/cerberauth/iamigrate/pkg/storage"
)

// ManifestFile is the name of the manifest an export writes next to its
// users file.
const ManifestFile = "manifest.json"

// WriteManifest writes m as manifest.json in dir, a path or storage URI.
func WriteManifest(ctx context.Context, dir string, m Manifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return storage.WriteFile(ctx, storage.Join(dir, ManifestFile), b)
}

// ReadManifest reads manifest.json from dir. It returns nil, with no error,
// when there is none.
func ReadManifest(ctx context.Context, dir string) (*Manifest, error) {
	b, err := storage.ReadFile(ctx, storage.Join(dir, ManifestFile))
	if errors.Is(err, storage.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("reading %s: %w", ManifestFile, err)
	}
	return &m, nil
}

// VerifyFile checks the file at uri against the SHA-256 recorded for it in
// the manifest next to it, when there is a manifest listing it. A wildcard
// checks every matching file. A file the manifest doesn't list, or no
// manifest, is not an error: the manifest vouches only for what it lists.
func VerifyFile(ctx context.Context, uri string) error {
	parts, err := storage.Glob(ctx, uri)
	if err != nil {
		return err
	}
	var m *Manifest
	for i, part := range parts {
		if i == 0 || storage.Dir(part) != storage.Dir(parts[0]) {
			if m, err = ReadManifest(ctx, storage.Dir(part)); err != nil {
				return err
			}
		}
		if m == nil {
			continue
		}
		if err := m.Verify(ctx, part); err != nil {
			return err
		}
	}
	return nil
}

// Verify checks the file at uri against the SHA-256 m lists for its name,
// if it lists one.
func (m Manifest) Verify(ctx context.Context, uri string) error {
	name := storage.Base(uri)
	want, ok := m.Files[name]
	if !ok {
		return nil
	}
	f, err := storage.Open(ctx, uri)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s doesn't match the SHA-256 in %s (%s, expected %s): it changed since the export, or is damaged; export it again, or remove it from %s's files to use it anyway",
			name, ManifestFile, got, want, ManifestFile)
	}
	return nil
}
