// Package storage opens a URI for streaming read or write, so every file
// iamigrate takes or produces can be a local path or an object in a store.
//
// A plain path and file:// URIs are local files. Every other scheme is
// registered by its backend; none is assumed, and an unknown one is an error
// listing the registered ones.
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Writer is a file being written. Nothing is visible at its URI until Commit
// succeeds; Close without a Commit discards what was written, so a failed run
// never leaves a truncated file behind.
type Writer interface {
	io.Writer
	// Commit makes the file visible, complete.
	Commit() error
	// Close discards the file unless Commit succeeded. It is safe, and a
	// no-op, after Commit, so `defer w.Close()` is always correct.
	Close() error
}

// Backend stores the files of one URI scheme.
type Backend interface {
	// Open streams the file at u.
	Open(ctx context.Context, u *url.URL) (io.ReadCloser, error)
	// Create starts writing the file at u. A read-only backend returns
	// ErrReadOnly.
	Create(ctx context.Context, u *url.URL) (Writer, error)
	// List returns the names of the files directly under the directory u (a
	// prefix, for an object store), in any order. A backend that can't list
	// returns ErrNotSupported.
	List(ctx context.Context, u *url.URL) ([]string, error)
}

// Errors backends return for what they don't do.
var (
	ErrReadOnly     = errors.New("storage is read-only")
	ErrNotSupported = errors.New("operation not supported by this storage")
)

var (
	mu       sync.RWMutex
	backends = map[string]Backend{}
)

// Register makes b the backend of URIs of the given scheme. It panics if the
// scheme is empty or already registered.
func Register(scheme string, b Backend) {
	scheme = strings.ToLower(scheme)
	if scheme == "" || b == nil {
		panic("storage: Register needs a scheme and a backend")
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := backends[scheme]; dup {
		panic("storage: scheme registered twice: " + scheme)
	}
	backends[scheme] = b
}

// Schemes returns the registered schemes, sorted.
func Schemes() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(backends))
	for s := range backends {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

var schemeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// IsURI reports whether s is a URI (scheme://...) rather than a local path.
func IsURI(s string) bool { return schemeRE.MatchString(s) }

// IsLocal reports whether s is a local path or a file:// URI.
func IsLocal(s string) bool {
	if !IsURI(s) {
		return true
	}
	return strings.HasPrefix(strings.ToLower(s), "file://")
}

// secretParams are the query parameters of a URI that carry a credential: a
// signed URL's signature, a SAS or access token.
var secretParams = map[string]bool{
	"sig": true, "signature": true, "token": true, "access_token": true,
	"sas": true, "sastoken": true, "sas_token": true, "password": true,
	"secret": true, "accesskey": true, "access_key": true, "key": true,
	"awsaccesskeyid": true, "googleaccessid": true,
}

// resolve parses s and picks its backend. A string without a scheme is a
// local path.
func resolve(s string) (Backend, *url.URL, error) {
	if s == "" {
		return nil, nil, errors.New("storage: empty path")
	}
	if !IsURI(s) {
		return lookup("file", &url.URL{Scheme: "file", Path: filepath.ToSlash(s)})
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, nil, fmt.Errorf("storage: invalid URI %q: %w", Redact(s), err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if err := checkNoCredentials(u); err != nil {
		return nil, nil, err
	}
	return lookup(u.Scheme, u)
}

func lookup(scheme string, u *url.URL) (Backend, *url.URL, error) {
	mu.RLock()
	b, ok := backends[scheme]
	mu.RUnlock()
	if !ok {
		return nil, nil, fmt.Errorf("storage: unsupported scheme %q (registered: %s)", scheme, strings.Join(Schemes(), ", "))
	}
	return b, u, nil
}

// checkNoCredentials refuses a URI holding a secret: a password, or a signed
// query string. Credentials come from the provider's standard credential
// chain or a secret reference, never from the URI, which ends up in shell
// history, job files and logs.
func checkNoCredentials(u *url.URL) error {
	if u.User != nil {
		if _, has := u.User.Password(); has {
			return fmt.Errorf("storage: %s URI must not hold a password; use the provider's credential chain or a secret reference", u.Scheme)
		}
	}
	for k := range u.Query() {
		lk := strings.ToLower(k)
		if secretParams[lk] || strings.HasPrefix(lk, "x-amz-") || strings.HasPrefix(lk, "x-goog-") || strings.HasPrefix(lk, "x-ms-") {
			return fmt.Errorf("storage: %s URI must not carry the credential %q (signed query strings are refused); use the provider's credential chain or a secret reference", u.Scheme, k)
		}
	}
	return nil
}

// Redact returns s without any user info or query string, for messages.
func Redact(s string) string {
	if !IsURI(s) {
		return s
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if at := strings.LastIndex(strings.SplitN(rest, "/", 2)[0], "@"); at >= 0 {
			s = s[:i+3] + rest[at+1:]
		}
	}
	return s
}

// Validate checks that uri can be resolved: it is a local path or a URI of a
// registered scheme, holding no credential. It reaches nothing.
func Validate(uri string) error {
	_, _, err := resolve(uri)
	return err
}

// Open streams the file at uri: a local path or a URI of a registered scheme.
// A file encrypted with age is decrypted on the fly, told by its header, with
// the identities of ctx's Crypto.
func Open(ctx context.Context, uri string) (io.ReadCloser, error) {
	rc, err := openRaw(ctx, uri)
	if err != nil {
		return nil, err
	}
	return decrypting(ctx, uri, rc)
}

// openRaw streams the file at uri as it is stored.
func openRaw(ctx context.Context, uri string) (io.ReadCloser, error) {
	b, u, err := resolve(uri)
	if err != nil {
		return nil, err
	}
	return b.Open(ctx, u)
}

// Create starts writing the file at uri; see Writer.
func Create(ctx context.Context, uri string) (Writer, error) {
	b, u, err := resolve(uri)
	if err != nil {
		return nil, err
	}
	return b.Create(ctx, u)
}

// ReadFile reads the whole file at uri.
func ReadFile(ctx context.Context, uri string) ([]byte, error) {
	r, err := Open(ctx, uri)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// WriteFile writes data to uri, visible once complete.
func WriteFile(ctx context.Context, uri string, data []byte) error {
	w, err := Create(ctx, uri)
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := w.Write(data); err != nil {
		return err
	}
	return w.Commit()
}

// Exists reports whether a file is at uri.
func Exists(ctx context.Context, uri string) (bool, error) {
	r, err := openRaw(ctx, uri)
	if errors.Is(err, ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	r.Close()
	return true, nil
}

// ErrNotExist is wrapped by the error of opening a file that isn't there.
var ErrNotExist = fs.ErrNotExist

// MkdirAll prepares the directory uri for files written under it: a local
// directory is created, an object store needs none.
func MkdirAll(ctx context.Context, uri string) error {
	b, u, err := resolve(uri)
	if err != nil {
		return err
	}
	if m, ok := b.(interface {
		MkdirAll(context.Context, *url.URL) error
	}); ok {
		return m.MkdirAll(ctx, u)
	}
	return nil
}

// Join appends elems to the directory uri, keeping its query options. For a
// local path it is filepath.Join.
func Join(uri string, elems ...string) string {
	if !IsURI(uri) {
		return filepath.Join(append([]string{uri}, elems...)...)
	}
	u, err := url.Parse(uri)
	if err != nil {
		return uri + "/" + strings.Join(elems, "/")
	}
	if strings.EqualFold(u.Scheme, "file") {
		u.Path = path.Join(append([]string{u.Path}, elems...)...)
		return u.String()
	}
	u.Path = path.Join(append([]string{"/" + strings.TrimPrefix(u.Path, "/")}, elems...)...)
	return u.String()
}

// Dir returns the directory (prefix) holding the file at uri.
func Dir(uri string) string {
	if !IsURI(uri) {
		return filepath.Dir(uri)
	}
	u, err := url.Parse(uri)
	if err != nil {
		return uri
	}
	d := path.Dir(u.Path)
	if d == "." {
		d = ""
	}
	u.Path = d
	return u.String()
}

// Base returns the file name at the end of uri, without its query options.
func Base(uri string) string {
	if !IsURI(uri) {
		return filepath.Base(uri)
	}
	u, err := url.Parse(uri)
	if err != nil {
		return path.Base(uri)
	}
	return path.Base(u.Path)
}

// Sibling returns the URI of the file called name in the same directory as
// uri: s3://b/exports/users.cmf.jsonl.gz and "organizations.cmf.jsonl" give
// s3://b/exports/organizations.cmf.jsonl.
func Sibling(uri, name string) string { return Join(Dir(uri), name) }

// HasMeta reports whether the last element of uri is a glob pattern.
func HasMeta(uri string) bool { return strings.ContainsAny(Base(uri), "*?[") }

// Glob returns the files matching uri in lexical order. Wildcards (*, ? and
// [...], as in path.Match) are allowed in the last path element only. A uri
// without wildcards is returned as is, unchecked. A pattern matching nothing
// is an error.
func Glob(ctx context.Context, uri string) ([]string, error) {
	if !HasMeta(uri) {
		return []string{uri}, nil
	}
	pattern := Base(uri)
	if _, err := path.Match(pattern, ""); err != nil {
		return nil, fmt.Errorf("storage: invalid pattern %q: %w", Redact(uri), err)
	}
	dir := Dir(uri)
	if strings.ContainsAny(strings.SplitN(dir, "?", 2)[0], "*?[") {
		return nil, fmt.Errorf("storage: wildcards are only allowed in the last element of %q", Redact(uri))
	}
	b, u, err := resolve(dir)
	if err != nil {
		return nil, err
	}
	names, err := b.List(ctx, u)
	if err != nil {
		return nil, fmt.Errorf("storage: listing %s: %w", Redact(dir), err)
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		if ok, _ := path.Match(pattern, n); ok {
			out = append(out, Join(dir, n))
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("storage: no file matches %s: %w", Redact(uri), ErrNotExist)
	}
	return out, nil
}
