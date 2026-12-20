package sftp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	istorage "github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/iamigrate/pkg/storage/storagetest"
	pkgsftp "github.com/pkg/sftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// server is an in-process SFTP server over the local file system, with one
// accepted user key.
type server struct {
	addr     string
	hostKey  ssh.PublicKey
	identity string // the user's private key file
}

func newSigner(t *testing.T) (ssh.Signer, ed25519.PrivateKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	s, err := ssh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return s, priv
}

func startServer(t *testing.T) *server {
	t.Helper()
	hostSigner, _ := newSigner(t)
	userSigner, userPriv := newSigner(t)

	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "iamigrate" && string(k.Marshal()) == string(userSigner.PublicKey().Marshal()) {
			return nil, nil
		}
		return nil, fmt.Errorf("unknown key")
	}}
	cfg.AddHostKey(hostSigner)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go serve(nc, cfg)
		}
	}()

	block, err := ssh.MarshalPrivateKey(userPriv, "")
	require.NoError(t, err)
	identity := filepath.Join(t.TempDir(), "id_ed25519")
	require.NoError(t, os.WriteFile(identity, pem.EncodeToMemory(block), 0o600))
	return &server{addr: l.Addr().String(), hostKey: hostSigner.PublicKey(), identity: identity}
}

func serve(nc net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range creqs {
				ok := r.Type == "subsystem" && len(r.Payload) > 4 && string(r.Payload[4:]) == "sftp"
				_ = r.Reply(ok, nil)
				if ok {
					srv, err := pkgsftp.NewServer(ch)
					if err == nil {
						_ = srv.Serve()
						_ = srv.Close()
					}
					return
				}
			}
		}()
	}
}

// knownHosts writes a known_hosts file listing the server's key.
func (s *server) knownHosts(t *testing.T, key ssh.PublicKey) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	require.NoError(t, os.WriteFile(p, []byte(knownhosts.Line([]string{s.addr}, key)+"\n"), 0o600))
	return p
}

func (s *server) uri(t *testing.T, dir string, knownHosts string) string {
	return fmt.Sprintf("sftp://iamigrate@%s%s?identity_file=%s&known_hosts=%s", s.addr, filepath.ToSlash(dir), s.identity, knownHosts)
}

func TestSchemeIsRegistered(t *testing.T) {
	assert.Contains(t, istorage.Schemes(), "sftp")
}

func TestContractAgainstAnInProcessServer(t *testing.T) {
	s := startServer(t)
	storagetest.Run(t, s.uri(t, t.TempDir(), s.knownHosts(t, s.hostKey)))
}

func TestWriteGoesToATemporaryNameUntilCommitted(t *testing.T) {
	s := startServer(t)
	dir := t.TempDir()
	base := s.uri(t, dir, s.knownHosts(t, s.hostKey))
	dest := filepath.Join(dir, "users.cmf.jsonl")

	w, err := istorage.Create(t.Context(), strings.Replace(base, dir, dir+"/users.cmf.jsonl", 1))
	require.NoError(t, err)
	_, err = w.Write([]byte("data"))
	require.NoError(t, err)
	entries, _ := os.ReadDir(dir)
	require.Len(t, entries, 1)
	assert.True(t, strings.HasSuffix(entries[0].Name(), ".part"), entries[0].Name())
	_, err = os.Stat(dest)
	assert.ErrorIs(t, err, os.ErrNotExist)

	require.NoError(t, w.Commit())
	require.NoError(t, w.Close())
	b, err := os.ReadFile(dest)
	require.NoError(t, err)
	assert.Equal(t, "data", string(b))
	entries, _ = os.ReadDir(dir)
	assert.Len(t, entries, 1, "the temporary file is gone")
}

func TestHostKeysAreAlwaysChecked(t *testing.T) {
	s := startServer(t)
	dir := t.TempDir()

	// No known_hosts file.
	missing := filepath.Join(t.TempDir(), "none")
	_, err := istorage.Open(t.Context(), s.uri(t, dir+"/f", missing))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "known_hosts")

	// A file that doesn't list the server: no trust on first use.
	other, _ := newSigner(t)
	empty := s.knownHosts(t, other.PublicKey())
	_, err = istorage.Open(t.Context(), s.uri(t, dir+"/f", empty))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key mismatch")

	// A file with another host's line only.
	unlisted := filepath.Join(t.TempDir(), "known_hosts")
	require.NoError(t, os.WriteFile(unlisted, []byte(knownhosts.Line([]string{"elsewhere.example.com:22"}, other.PublicKey())+"\n"), 0o600))
	_, err = istorage.Open(t.Context(), s.uri(t, dir+"/f", unlisted))
	require.Error(t, err)
}

func TestURIMustNameAUserAndRefusesPasswords(t *testing.T) {
	_, err := istorage.Open(t.Context(), "sftp://host.example.com/data/users.csv")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no user")

	_, err = istorage.Open(t.Context(), "sftp://user:hunter2@host.example.com/data/users.csv")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "hunter2")
}

func TestUnknownOptionIsRefused(t *testing.T) {
	_, err := istorage.Open(t.Context(), "sftp://user@host.example.com/users.csv?strict_host_key_checking=no")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown option")
}

// TestOpenSSH runs the storage contract against a disposable OpenSSH server
// (see .docker/sftp), when IAMIGRATE_TEST_SFTP_ADDR (host:port) and
// IAMIGRATE_TEST_SFTP_IDENTITY (the private key it accepts for the user
// "iamigrate") are set.
func TestOpenSSH(t *testing.T) {
	addr, identity := os.Getenv("IAMIGRATE_TEST_SFTP_ADDR"), os.Getenv("IAMIGRATE_TEST_SFTP_IDENTITY")
	if addr == "" || identity == "" {
		t.Skip("IAMIGRATE_TEST_SFTP_ADDR and IAMIGRATE_TEST_SFTP_IDENTITY are not set")
	}
	// Pin the server's key the way `ssh-keyscan` would: this is the test's
	// stand-in for an operator's known_hosts.
	var hostKey ssh.PublicKey
	conn, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: "iamigrate",
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			hostKey = k
			return nil
		},
	})
	if conn != nil {
		conn.Close()
	}
	require.NotNil(t, hostKey, "the server sent no host key (%v)", err)
	known := filepath.Join(t.TempDir(), "known_hosts")
	require.NoError(t, os.WriteFile(known, []byte(knownhosts.Line([]string{addr}, hostKey)+"\n"), 0o600))

	dir := fmt.Sprintf("/config/storage-%d", time.Now().UnixNano())
	storagetest.Run(t, fmt.Sprintf("sftp://iamigrate@%s%s?identity_file=%s&known_hosts=%s", addr, dir, identity, known))
}
