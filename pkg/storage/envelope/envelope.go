// Package envelope encrypts files with a data key wrapped by a key manager
// (AWS KMS, Google Cloud KMS, Azure Key Vault): the file gets a random data
// key, which the key manager wraps and the file's header stores. The key
// material never leaves the key manager, and rotation, access policies and
// audit logs stay there.
//
// It builds on age: the data key is the age file key, and the wrapped key is
// a stanza of the header, so a file can be encrypted to a key manager and an
// age recipient at once (a break-glass key), and the payload is streamed and
// authenticated as for any age file.
package envelope

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"filippo.io/age"
	"github.com/cerberauth/iamigrate/pkg/storage"
)

// noJob stands for the job in a stanza of a file written outside a job.
const noJob = "-"

// Context is what a wrapped key is bound to: the role of the file it protects
// and the job that wrote it. The key manager checks it again to unwrap the
// key, so a key can't be moved to a file of another role or job.
type Context struct {
	Role string
	Job  string
}

// Map returns c as the string map key managers take as an encryption context
// or additional authenticated data.
func (c Context) Map() map[string]string {
	m := map[string]string{"iamigrate:role": c.Role}
	if c.Job != "" {
		m["iamigrate:job"] = c.Job
	}
	return m
}

// Bytes returns c as the additional authenticated data of key managers that
// take bytes rather than a map: a fixed encoding, so that the same context
// always gives the same bytes.
func (c Context) Bytes() []byte {
	return []byte("iamigrate:role=" + c.Role + ";iamigrate:job=" + c.Job)
}

// Wrapper wraps and unwraps data keys through one key manager.
type Wrapper interface {
	// Wrap encrypts key under the manager's key, bound to c. It returns the
	// reference of the key that did, as it must be named to unwrap (the full
	// resource name, or ARN, of the key, with its version), and the wrapped
	// key.
	Wrap(ctx context.Context, key []byte, c Context) (keyRef string, wrapped []byte, err error)
	// Unwrap decrypts a key wrapped by the key keyRef names, bound to c.
	Unwrap(ctx context.Context, keyRef string, wrapped []byte, c Context) ([]byte, error)
}

// NewRecipient returns the recipient of the files encrypted under the key
// manager's key by w, its header stanza typed stanza. spec is the --encrypt
// value it was parsed from.
func NewRecipient(spec, stanza string, w Wrapper) storage.Recipient {
	return recipient{spec: spec, stanza: stanza, w: w}
}

type recipient struct {
	spec, stanza string
	w            Wrapper
}

func (r recipient) String() string { return r.spec }

func (r recipient) For(f storage.File) (age.Recipient, error) {
	return fileRecipient{stanza: r.stanza, w: r.w, c: Context{Role: string(f.Role), Job: f.Job}}, nil
}

// fileRecipient is the recipient for one file.
type fileRecipient struct {
	stanza string
	w      Wrapper
	c      Context
}

// Wrap implements age.Recipient.
func (r fileRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	ref, wrapped, err := r.w.Wrap(context.Background(), fileKey, r.c)
	if err != nil {
		return nil, fmt.Errorf("%s: wrapping the data key: %w", r.stanza, err)
	}
	job := r.c.Job
	if job == "" {
		job = noJob
	}
	return []*age.Stanza{{Type: r.stanza, Args: []string{ref, r.c.Role, job}, Body: wrapped}}, nil
}

// NewIdentity returns the identity that unwraps the stanzas typed stanza,
// asking resolve for the Wrapper of the key a stanza names. A stanza of
// another type is not its own. Nothing is contacted until one is found.
func NewIdentity(ctx context.Context, stanza string, resolve func(ctx context.Context, keyRef string) (Wrapper, error)) age.Identity {
	return identity{ctx: ctx, stanza: stanza, resolve: resolve}
}

type identity struct {
	ctx     context.Context
	stanza  string
	resolve func(ctx context.Context, keyRef string) (Wrapper, error)
}

// Unwrap implements age.Identity.
func (i identity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	var lastErr error
	for _, s := range stanzas {
		if s.Type != i.stanza {
			continue
		}
		if len(s.Args) != 3 {
			return nil, fmt.Errorf("%s: malformed stanza in the file header", i.stanza)
		}
		ref, role, job := s.Args[0], s.Args[1], s.Args[2]
		if job == noJob {
			job = ""
		}
		w, err := i.resolve(i.ctx, ref)
		if err != nil {
			lastErr = err
			continue
		}
		key, err := w.Unwrap(i.ctx, ref, s.Body, Context{Role: role, Job: job})
		if err != nil {
			lastErr = fmt.Errorf("%s: unwrapping the data key: %w", i.stanza, err)
			continue
		}
		return key, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, age.ErrIncorrectIdentity
}

// SplitSpec splits an --encrypt spec scheme://key?options into the key
// reference and the options. The key reference is taken as it is, without URL
// parsing: key names hold colons and slashes.
func SplitSpec(spec, scheme string) (ref string, opts map[string]string, err error) {
	rest, ok := strings.CutPrefix(spec, scheme+"://")
	if !ok {
		return "", nil, fmt.Errorf("%q is not a %s:// spec", storage.Redact(spec), scheme)
	}
	ref, query, _ := strings.Cut(rest, "?")
	if ref == "" {
		return "", nil, errors.New("names no key")
	}
	opts = map[string]string{}
	if query != "" {
		for _, kv := range strings.Split(query, "&") {
			k, v, _ := strings.Cut(kv, "=")
			opts[k] = v
		}
	}
	return ref, opts, nil
}
