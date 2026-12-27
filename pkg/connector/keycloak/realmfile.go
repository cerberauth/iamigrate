package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/storage"
)

// exportFiles returns the files of a `kc.sh export` holding users: path
// itself if it's a file (`--file`), else, for a directory (`--dir`, or a
// prefix in an object store), its realm file and users files, whose names
// end in "-realm.json" and "-users-<n>.json". A wildcard path returns the
// files it matches, in lexical order.
func exportFiles(ctx context.Context, path string) ([]string, error) {
	if storage.HasMeta(path) {
		return storage.Glob(ctx, path)
	}
	if !storage.IsURI(path) {
		info, err := os.Stat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return []string{path}, nil
		}
	}

	all, err := storage.Glob(ctx, storage.Join(path, "*.json"))
	if err != nil {
		if storage.IsURI(path) {
			// Not a prefix holding JSON files (or a store that can't
			// list): path names the export file itself.
			return []string{path}, nil
		}
		return nil, fmt.Errorf("keycloak: no *-realm.json or *-users-*.json file in %s", path)
	}
	var files []string
	for _, f := range all {
		name := storage.Base(f)
		if strings.HasSuffix(name, "-realm.json") || strings.Contains(name, "-users-") {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("keycloak: no *-realm.json or *-users-*.json file in %s", storage.Redact(path))
	}
	return files, nil
}

// keyUsers is the users of a realm export, and of a partial import.
const keyUsers = "users"

// readExportUsers streams the "users" array of one realm export file into
// fn, one user at a time, skipping every other realm setting. Both a realm
// file and a users file are a single JSON object with a top-level "users"
// array; an export of every realm (a top-level array) is rejected.
func readExportUsers(r io.Reader, fn func(userRepresentation) error) error {
	dec := json.NewDecoder(r)
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("keycloak: reading realm export: %w", err)
	}
	if tok != json.Delim('{') {
		return fmt.Errorf("keycloak: realm export must be a single realm object; export one realm with `kc.sh export --realm <name>`")
	}

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("keycloak: reading realm export: %w", err)
		}
		if key, _ := keyTok.(string); key != keyUsers {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return fmt.Errorf("keycloak: reading realm export: %w", err)
			}
			continue
		}

		if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
			return fmt.Errorf("keycloak: realm export \"users\" is not an array")
		}
		for dec.More() {
			var u userRepresentation
			if err := dec.Decode(&u); err != nil {
				return fmt.Errorf("keycloak: decoding exported user: %w", err)
			}
			if err := fn(u); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("keycloak: reading realm export: %w", err)
		}
	}
	return nil
}
