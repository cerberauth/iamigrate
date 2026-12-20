package connector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/storage"
)

// Directory is the organizations and roles a source exported besides its
// users, whom memberships and global roles tie to them by source ID.
type Directory struct {
	Organizations []cmf.Organization
	Roles         []cmf.Role
}

// DirectorySource is a SourceConnector that can export organizations and
// roles too. Directory returns what its last Export found, nil when that
// export wasn't asked for them.
type DirectorySource interface {
	Directory() *Directory
}

// WriteDirectory writes the organizations and roles src's last export found
// to cmf.OrganizationsFile and cmf.RolesFile in dir, where import reads them
// next to the users file. It writes nothing when src exported none, so an
// export that wasn't asked for them leaves those files alone. It returns the
// SHA-256 of each file written, by name, for the export's manifest.
func WriteDirectory(ctx context.Context, dir string, src SourceConnector) (map[string]string, error) {
	ds, ok := src.(DirectorySource)
	if !ok {
		return nil, nil
	}
	d := ds.Directory()
	if d == nil {
		return nil, nil
	}
	var orgs, roles bytes.Buffer
	if err := cmf.WriteOrganizations(&orgs, d.Organizations); err != nil {
		return nil, err
	}
	if err := cmf.WriteRoles(&roles, d.Roles); err != nil {
		return nil, err
	}
	sums := map[string]string{}
	for _, f := range []struct {
		name string
		b    []byte
	}{{cmf.OrganizationsFile, orgs.Bytes()}, {cmf.RolesFile, roles.Bytes()}} {
		if err := storage.WriteFileAs(ctx, storage.Join(dir, f.name), f.b, storage.RoleDirectory); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(f.b)
		sums[f.name] = hex.EncodeToString(sum[:])
	}
	return sums, nil
}

// ReadDirectory reads cmf.OrganizationsFile and cmf.RolesFile from dir,
// each left empty when the file isn't there.
func ReadDirectory(ctx context.Context, dir string) (Directory, error) {
	var d Directory
	var err error
	if d.Organizations, err = readOptional(ctx, storage.Join(dir, cmf.OrganizationsFile), cmf.ReadOrganizations); err != nil {
		return d, err
	}
	d.Roles, err = readOptional(ctx, storage.Join(dir, cmf.RolesFile), cmf.ReadRoles)
	return d, err
}

func readOptional[T any](ctx context.Context, path string, read func(io.Reader) ([]T, error)) ([]T, error) {
	f, err := storage.Open(ctx, path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return read(f)
}
