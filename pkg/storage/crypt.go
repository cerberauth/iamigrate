package storage

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	"github.com/cerberauth/iamigrate/pkg/secret"
)

// Role says what a file holds, to refuse writing the secret ones in clear to
// a remote store, and for an envelope key to be bound to the kind of file it
// protects.
type Role string

// The roles of the files iamigrate writes.
const (
	// RoleUsers is a CMF users file.
	RoleUsers Role = "users"
	// RoleDirectory is a CMF organizations or roles file.
	RoleDirectory Role = "directory"
	// RolePasswords is the cleartext passwords `set-passwords` generated.
	RolePasswords Role = "passwords"
	// RoleAnswerKey is the cleartext answer key of a generated fixture.
	RoleAnswerKey Role = "answer-key"
	// RoleReport is an import, rollback or diff report.
	RoleReport Role = "report"
	// RoleVerifiers is the verifier table of the lazy strategies: password
	// hashes.
	RoleVerifiers Role = "verifiers"
)

// secret reports whether files of r hold cleartext secrets.
func (r Role) secret() bool { return r == RolePasswords || r == RoleAnswerKey || r == RoleVerifiers }

// File describes a file about to be written, for a Recipient to bind the key
// it wraps to it.
type File struct {
	Role Role
	// Job is the ID of the job writing the file, empty outside a job.
	Job string
}

// Recipient is someone a file is encrypted to. It is asked for the age
// recipient of each file, so one that wraps keys through a key manager can
// bind them to the file's role and job.
type Recipient interface {
	// String is the spec the recipient was parsed from, to record in a job.
	String() string
	// For returns the age recipient to encrypt the described file to.
	For(File) (age.Recipient, error)
}

// Crypto is the encryption configuration of a run.
type Crypto struct {
	// Recipients every file written with CreateAs is encrypted to.
	Recipients []Recipient
	// Identities files read are decrypted with.
	Identities []age.Identity
	// AllowPlaintext lets cleartext secrets be written to a remote store.
	AllowPlaintext bool
	// Job is the ID of the job running, if any.
	Job string
}

type cryptoKey struct{}

// WithCrypto returns ctx carrying c.
func WithCrypto(ctx context.Context, c Crypto) context.Context {
	return context.WithValue(ctx, cryptoKey{}, c)
}

// CryptoFrom returns the Crypto of ctx, the zero value if it has none.
func CryptoFrom(ctx context.Context) Crypto {
	c, _ := ctx.Value(cryptoKey{}).(Crypto)
	return c
}

var (
	recipientMu      sync.RWMutex
	recipientSchemes = map[string]func(spec string) (Recipient, error){}
)

// RegisterRecipientScheme makes parse the parser of --encrypt specs that are
// URIs of scheme, such as awskms://... It panics on a duplicate scheme.
func RegisterRecipientScheme(scheme string, parse func(spec string) (Recipient, error)) {
	recipientMu.Lock()
	defer recipientMu.Unlock()
	if _, dup := recipientSchemes[scheme]; dup {
		panic("storage: recipient scheme registered twice: " + scheme)
	}
	recipientSchemes[scheme] = parse
}

// RecipientSchemes returns the registered recipient forms, sorted: "age", and
// the schemes of key managers.
func RecipientSchemes() []string {
	recipientMu.RLock()
	defer recipientMu.RUnlock()
	out := []string{"age"}
	for s := range recipientSchemes {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ParseRecipient parses an --encrypt spec: age:<recipient> for an age X25519,
// post-quantum or SSH public key, or a URI of a registered key manager.
func ParseRecipient(spec string) (Recipient, error) {
	if rest, ok := strings.CutPrefix(spec, "age:"); ok {
		r, err := parseAgeRecipient(rest)
		if err != nil {
			return nil, err
		}
		return ageRecipient{spec: spec, r: r}, nil
	}
	if IsURI(spec) {
		scheme, _, _ := strings.Cut(spec, "://")
		scheme = strings.ToLower(scheme)
		recipientMu.RLock()
		parse, ok := recipientSchemes[scheme]
		recipientMu.RUnlock()
		if ok {
			return parse(spec)
		}
	}
	return nil, fmt.Errorf("unsupported --encrypt %q: want one of %s", Redact(spec), strings.Join(RecipientSchemes(), ", ")+" (age:<recipient>, or a key manager's URI)")
}

// ParseRecipients parses every --encrypt spec.
func ParseRecipients(specs []string) ([]Recipient, error) {
	out := make([]Recipient, 0, len(specs))
	for _, s := range specs {
		r, err := ParseRecipient(s)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func parseAgeRecipient(s string) (age.Recipient, error) {
	switch {
	case strings.HasPrefix(s, "age1pq1"):
		return age.ParseHybridRecipient(s)
	case strings.HasPrefix(s, "age1"):
		return age.ParseX25519Recipient(s) //nolint:staticcheck // X25519 recipients are what most age keys are
	case strings.HasPrefix(s, "ssh-"):
		return agessh.ParseRecipient(s) //nolint:staticcheck // an SSH public key is a recipient people already have
	}
	return nil, errors.New("--encrypt age: wants an age1... or age1pq1... recipient, or an ssh-ed25519/ssh-rsa public key")
}

// ageRecipient is a fixed age recipient.
type ageRecipient struct {
	spec string
	r    age.Recipient
}

func (a ageRecipient) String() string                  { return a.spec }
func (a ageRecipient) For(File) (age.Recipient, error) { return a.r, nil }

var (
	identityMu        sync.RWMutex
	identityFactories []func(ctx context.Context) age.Identity
)

// RegisterIdentityFactory adds an identity that every decryption tries, along
// with the --identity keys: one of a key manager, whose keys are named by the
// file's own header, so it needs no flag. It is told the file's stanzas, and
// must report age.ErrIncorrectIdentity for the ones it doesn't know, without
// reaching any service.
func RegisterIdentityFactory(f func(ctx context.Context) age.Identity) {
	identityMu.Lock()
	defer identityMu.Unlock()
	identityFactories = append(identityFactories, f)
}

// LoadIdentities reads the age identity files at paths (AGE-SECRET-KEY-1...
// lines, or an SSH private key). A path may be a secret reference, resolving
// to the identity itself.
func LoadIdentities(paths []string) ([]age.Identity, error) {
	var out []age.Identity
	for _, p := range paths {
		var b []byte
		if secret.IsRef(p) {
			v, err := secret.Resolve(context.Background(), p)
			if err != nil {
				return nil, fmt.Errorf("--identity: %w", err)
			}
			b, p = []byte(v), secret.Redact(p)
		} else {
			var err error
			if b, err = os.ReadFile(p); err != nil {
				return nil, fmt.Errorf("--identity: %w", err)
			}
		}
		if bytes.Contains(b, []byte("PRIVATE KEY-----")) {
			id, err := agessh.ParseIdentity(b)
			if err != nil {
				return nil, fmt.Errorf("--identity %s: %w", p, err)
			}
			out = append(out, id)
			continue
		}
		ids, err := age.ParseIdentities(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("--identity %s: %w", p, err)
		}
		out = append(out, ids...)
	}
	return out, nil
}

// CreateAs starts writing the file at uri, holding what role says. It is
// encrypted to the recipients of ctx's Crypto, streaming; with none it is
// plain, except that cleartext secrets are refused on a remote store unless
// Crypto.AllowPlaintext. Anything written through the Writer is hashed,
// compressed and the like before it is encrypted, as the caller layers it.
func CreateAs(ctx context.Context, uri string, role Role) (Writer, error) {
	c := CryptoFrom(ctx)
	if len(c.Recipients) == 0 {
		if role.secret() && !IsLocal(uri) && !c.AllowPlaintext {
			return nil, fmt.Errorf("storage: refusing to write the cleartext %s to %s: encrypt it (--encrypt), or pass --allow-plaintext", role, Redact(uri))
		}
		return Create(ctx, uri)
	}
	recs := make([]age.Recipient, 0, len(c.Recipients))
	for _, r := range c.Recipients {
		ar, err := r.For(File{Role: role, Job: c.Job})
		if err != nil {
			return nil, err
		}
		recs = append(recs, ar)
	}
	w, err := Create(ctx, uri)
	if err != nil {
		return nil, err
	}
	enc, err := age.Encrypt(w, recs...)
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("storage: encrypting %s: %w", Redact(uri), err)
	}
	return &encWriter{Writer: w, enc: enc}, nil
}

// WriteFileAs writes data to uri as CreateAs does.
func WriteFileAs(ctx context.Context, uri string, data []byte, role Role) error {
	w, err := CreateAs(ctx, uri, role)
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err := w.Write(data); err != nil {
		return err
	}
	return w.Commit()
}

// encWriter encrypts what is written before it reaches the file.
type encWriter struct {
	Writer
	enc  io.WriteCloser
	done bool
}

func (w *encWriter) Write(p []byte) (int, error) { return w.enc.Write(p) }

func (w *encWriter) Commit() error {
	if w.done {
		return nil
	}
	w.done = true
	if err := w.enc.Close(); err != nil {
		_ = w.Close()
		return err
	}
	return w.Writer.Commit()
}

// Detected age file headers: the binary format, and its ASCII armor.
var (
	ageMagic   = []byte("age-encryption.org/v1\n")
	armorMagic = []byte("-----BEGIN AGE ENCRYPTED FILE-----")
)

// decrypting wraps rc, if it holds an age file, in a reader of its plaintext.
// The format is told by the header, as gzip is by its magic number.
func decrypting(ctx context.Context, uri string, rc io.ReadCloser) (io.ReadCloser, error) {
	br := bufio.NewReaderSize(rc, 4096)
	head, _ := br.Peek(len(armorMagic))
	binary := bytes.HasPrefix(head, ageMagic)
	armored := bytes.HasPrefix(head, armorMagic)
	if !binary && !armored {
		return readCloser{br, rc}, nil
	}
	ids := append([]age.Identity(nil), CryptoFrom(ctx).Identities...)
	identityMu.RLock()
	for _, f := range identityFactories {
		ids = append(ids, f(ctx))
	}
	identityMu.RUnlock()
	if len(ids) == 0 {
		rc.Close()
		return nil, fmt.Errorf("storage: %s is encrypted: pass --identity <file> with a key it was encrypted to", Redact(uri))
	}
	var src io.Reader = br
	if armored {
		src = armor.NewReader(br)
	}
	plain, err := age.Decrypt(src, ids...)
	if err != nil {
		rc.Close()
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, fmt.Errorf("storage: %s is encrypted, and none of the --identity keys (or key manager) decrypts it: pass --identity <file> with a key it was encrypted to", Redact(uri))
		}
		return nil, fmt.Errorf("storage: decrypting %s: %w", Redact(uri), err)
	}
	return readCloser{plain, rc}, nil
}

type readCloser struct {
	io.Reader
	io.Closer
}
