// Package sftp registers the sftp:// storage scheme, for files on an SSH
// server.
//
//	sftp://user@host[:port]/absolute/path/users.cmf.jsonl.gz
//
// The user name is the only credential the URI may hold. The rest comes from
// the environment and options in the query string, never the URI:
//
//	known_hosts   the known_hosts file the server's host key is checked against
//	              (else $IAMIGRATE_SFTP_KNOWN_HOSTS, else ~/.ssh/known_hosts).
//	              It is required: there is no trust on first use, and a host
//	              missing from the file or whose key changed is refused.
//	identity_file the private key file to authenticate with (else
//	              $IAMIGRATE_SFTP_IDENTITY_FILE); its passphrase, if any, is
//	              read from $IAMIGRATE_SFTP_KEY_PASSPHRASE.
//
// Without an identity file, the keys of the SSH agent ($SSH_AUTH_SOCK) are
// tried, then the password of $IAMIGRATE_SFTP_PASSWORD.
//
// A file is written to a temporary name beside its destination and renamed
// once complete.
package sftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/cerberauth/iamigrate/pkg/storage"
	pkgsftp "github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Scheme is the URI scheme this package registers.
const Scheme = "sftp"

// Environment variables the connection reads.
const (
	EnvKnownHosts        = "IAMIGRATE_SFTP_KNOWN_HOSTS"
	EnvIdentityFile      = "IAMIGRATE_SFTP_IDENTITY_FILE"
	EnvKeyPassphrase     = "IAMIGRATE_SFTP_KEY_PASSPHRASE"
	EnvPassword          = "IAMIGRATE_SFTP_PASSWORD"
	defaultPort          = "22"
	connectTimeout       = 30 * time.Second
	paramKnownHosts      = "known_hosts"
	paramIdentityFile    = "identity_file"
	temporaryFilePattern = ".%s.%d.part"
)

func init() { storage.Register(Scheme, &Backend{clients: map[string]*pkgsftp.Client{}}) }

// Backend is the sftp:// storage.Backend. It keeps one connection per server
// and user for the life of the process.
type Backend struct {
	mu      sync.Mutex
	clients map[string]*pkgsftp.Client
}

// target is what an sftp:// URI names.
type target struct {
	addr, user, path     string
	knownHosts, identity string
}

func parse(u *url.URL) (target, error) {
	if u.Hostname() == "" {
		return target{}, fmt.Errorf("sftp: %q names no host", storage.Redact(u.String()))
	}
	if u.User == nil || u.User.Username() == "" {
		return target{}, fmt.Errorf("sftp: %q names no user: use sftp://user@host/path", storage.Redact(u.String()))
	}
	port := u.Port()
	if port == "" {
		port = defaultPort
	}
	q := u.Query()
	for k := range q {
		if k != paramKnownHosts && k != paramIdentityFile {
			return target{}, fmt.Errorf("sftp: unknown option %q (supported: %s, %s)", k, paramKnownHosts, paramIdentityFile)
		}
	}
	t := target{
		addr:       net.JoinHostPort(u.Hostname(), port),
		user:       u.User.Username(),
		path:       u.Path,
		knownHosts: first(q.Get(paramKnownHosts), os.Getenv(EnvKnownHosts)),
		identity:   first(q.Get(paramIdentityFile), os.Getenv(EnvIdentityFile)),
	}
	if t.path == "" {
		t.path = "/"
	}
	return t, nil
}

func first(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

// hostKeyCallback checks the server's key against the known_hosts file. There
// is no fallback that trusts an unknown host.
func hostKeyCallback(file string) (ssh.HostKeyCallback, error) {
	if file == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, errors.New("sftp: no known_hosts file: pass known_hosts=<file> or set $" + EnvKnownHosts)
		}
		file = filepath.Join(home, ".ssh", "known_hosts")
	}
	cb, err := knownhosts.New(file)
	if err != nil {
		return nil, fmt.Errorf("sftp: reading known_hosts file %s: %w (host keys are always checked: add the server with `ssh-keyscan`, or pass known_hosts=<file> or set $%s)", file, err, EnvKnownHosts)
	}
	return cb, nil
}

// authMethods returns the ways to authenticate, and a function releasing
// what they hold (the connection to the SSH agent) once connected.
func authMethods(identity string) ([]ssh.AuthMethod, func(), error) {
	var methods []ssh.AuthMethod
	release := func() {}
	if identity != "" {
		var pem []byte
		if secret.IsRef(identity) {
			v, err := secret.Resolve(context.Background(), identity)
			if err != nil {
				return nil, nil, fmt.Errorf("sftp: identity: %w", err)
			}
			pem, identity = []byte(v), secret.Redact(identity)
		} else {
			var err error
			if pem, err = os.ReadFile(identity); err != nil {
				return nil, nil, fmt.Errorf("sftp: reading identity file: %w", err)
			}
		}
		var signer ssh.Signer
		var err error
		pass, err := secret.Resolve(context.Background(), os.Getenv(EnvKeyPassphrase))
		if err != nil {
			return nil, nil, fmt.Errorf("sftp: key passphrase: %w", err)
		}
		if pass != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(pem, []byte(pass))
		} else {
			signer, err = ssh.ParsePrivateKey(pem)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("sftp: parsing identity file %s: %w", identity, err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	} else if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		if conn, err := net.Dial("unix", sock); err == nil { //nolint:gosec // the user's own $SSH_AUTH_SOCK
			methods = append(methods, ssh.PublicKeysCallback(agent.NewClient(conn).Signers))
			release = func() { conn.Close() }
		}
	}
	if pw := os.Getenv(EnvPassword); pw != "" {
		pw, err := secret.Resolve(context.Background(), pw)
		if err != nil {
			return nil, nil, fmt.Errorf("sftp: password: %w", err)
		}
		methods = append(methods, ssh.Password(pw))
	}
	if len(methods) == 0 {
		return nil, nil, fmt.Errorf("sftp: no credentials: pass identity_file=<private key>, run an SSH agent, or set $%s", EnvPassword)
	}
	return methods, release, nil
}

// client returns the connection to the server t names.
func (b *Backend) client(ctx context.Context, t target) (*pkgsftp.Client, error) {
	key := strings.Join([]string{t.user, t.addr, t.knownHosts, t.identity}, "\x00")
	b.mu.Lock()
	defer b.mu.Unlock()
	if c, ok := b.clients[key]; ok {
		if _, err := c.Getwd(); err == nil {
			return c, nil
		}
		c.Close()
		delete(b.clients, key)
	}
	hk, err := hostKeyCallback(t.knownHosts)
	if err != nil {
		return nil, err
	}
	auth, release, err := authMethods(t.identity)
	if err != nil {
		return nil, err
	}
	defer release()
	cfg := &ssh.ClientConfig{User: t.user, Auth: auth, HostKeyCallback: hk, Timeout: connectTimeout}
	d := net.Dialer{Timeout: connectTimeout}
	nc, err := d.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, fmt.Errorf("sftp: connecting to %s: %w", t.addr, err)
	}
	sc, chans, reqs, err := ssh.NewClientConn(nc, t.addr, cfg)
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("sftp: connecting to %s: %w", t.addr, err)
	}
	c, err := pkgsftp.NewClient(ssh.NewClient(sc, chans, reqs))
	if err != nil {
		sc.Close()
		return nil, fmt.Errorf("sftp: starting the SFTP subsystem on %s: %w", t.addr, err)
	}
	b.clients[key] = c
	return c, nil
}

func (b *Backend) connect(ctx context.Context, u *url.URL) (*pkgsftp.Client, target, error) {
	t, err := parse(u)
	if err != nil {
		return nil, t, err
	}
	c, err := b.client(ctx, t)
	return c, t, err
}

// Open implements storage.Backend.
func (b *Backend) Open(ctx context.Context, u *url.URL) (io.ReadCloser, error) {
	c, t, err := b.connect(ctx, u)
	if err != nil {
		return nil, err
	}
	f, err := c.Open(t.path)
	if err != nil {
		return nil, wrap(t, err)
	}
	return f, nil
}

// Create implements storage.Backend. The file is written under a temporary
// name, renamed over its destination on Commit.
func (b *Backend) Create(ctx context.Context, u *url.URL) (storage.Writer, error) {
	c, t, err := b.connect(ctx, u)
	if err != nil {
		return nil, err
	}
	// Like an object store, a file can be written under a directory that
	// doesn't exist yet.
	if err := c.MkdirAll(path.Dir(t.path)); err != nil {
		return nil, wrap(t, err)
	}
	tmp := path.Join(path.Dir(t.path), fmt.Sprintf(temporaryFilePattern, path.Base(t.path), time.Now().UnixNano()))
	f, err := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return nil, wrap(t, err)
	}
	// Files may hold password hashes.
	_ = f.Chmod(0o600)
	return &writer{c: c, f: f, tmp: tmp, dest: t.path, t: t}, nil
}

// List implements storage.Backend.
func (b *Backend) List(ctx context.Context, u *url.URL) ([]string, error) {
	c, t, err := b.connect(ctx, u)
	if err != nil {
		return nil, err
	}
	infos, err := c.ReadDir(t.path)
	if err != nil {
		return nil, wrap(t, err)
	}
	var names []string
	for _, fi := range infos {
		if fi.Mode().IsRegular() && !strings.HasSuffix(fi.Name(), ".part") {
			names = append(names, fi.Name())
		}
	}
	return names, nil
}

// MkdirAll creates the directory u names.
func (b *Backend) MkdirAll(ctx context.Context, u *url.URL) error {
	c, t, err := b.connect(ctx, u)
	if err != nil {
		return err
	}
	if err := c.MkdirAll(t.path); err != nil {
		return wrap(t, err)
	}
	return nil
}

type writer struct {
	c         *pkgsftp.Client
	f         *pkgsftp.File
	tmp, dest string
	t         target
	done      bool
}

func (w *writer) Write(p []byte) (int, error) { return w.f.Write(p) }

func (w *writer) Commit() error {
	if w.done {
		return nil
	}
	w.done = true
	if err := w.f.Close(); err != nil {
		_ = w.c.Remove(w.tmp)
		return wrap(w.t, err)
	}
	// POSIX rename replaces an existing destination, which plain SFTP rename
	// refuses to.
	if err := w.c.PosixRename(w.tmp, w.dest); err != nil {
		if err := w.c.Rename(w.tmp, w.dest); err != nil {
			_ = w.c.Remove(w.tmp)
			return wrap(w.t, err)
		}
	}
	return nil
}

func (w *writer) Close() error {
	if w.done {
		return nil
	}
	w.done = true
	_ = w.f.Close()
	_ = w.c.Remove(w.tmp)
	return nil
}

// wrap adds the server to err, keeping fs.ErrNotExist matchable.
func wrap(t target, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("sftp: %s%s: %w", t.addr, t.path, storage.ErrNotExist)
	}
	return fmt.Errorf("sftp: %s%s: %w", t.addr, t.path, err)
}
