// Package gcpkms registers the gcpkms:// recipient of --encrypt: files are
// encrypted with a random data key, wrapped by a Google Cloud KMS key.
//
//	--encrypt gcpkms://projects/acme/locations/europe-west1/keyRings/iamigrate/cryptoKeys/migration
//
// Credentials are Application Default Credentials (GOOGLE_APPLICATION_CREDENTIALS,
// Workload Identity, the metadata server). The data key is wrapped and
// unwrapped by KMS (Encrypt and Decrypt): the key material never leaves it.
// The wrap is bound, as additional authenticated data, to the role of the file
// (users, passwords, ...) and to the job that wrote it, so a wrapped key can't
// be moved to another kind of file. Reading needs
// roles/cloudkms.cryptoKeyDecrypter on the key, and no flag: the file's header
// names the key.
package gcpkms

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"filippo.io/age"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/iamigrate/pkg/storage/envelope"
	"github.com/googleapis/gax-go/v2"
)

// Scheme is the --encrypt scheme, and Stanza the type of the header stanza
// holding the wrapped key.
const (
	Scheme = "gcpkms"
	Stanza = "gcpkms"
)

var keyName = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+(/cryptoKeyVersions/[^/]+)?$`)

func init() {
	storage.RegisterRecipientScheme(Scheme, parse)
	storage.RegisterIdentityFactory(func(ctx context.Context) age.Identity {
		return envelope.NewIdentity(ctx, Stanza, forKey)
	})
}

func parse(spec string) (storage.Recipient, error) {
	ref, opts, err := envelope.SplitSpec(spec, Scheme)
	if err != nil {
		return nil, fmt.Errorf("--encrypt %s: %w", storage.Redact(spec), err)
	}
	if len(opts) > 0 {
		return nil, fmt.Errorf("--encrypt %s: gcpkms takes no options", storage.Redact(spec))
	}
	if !keyName.MatchString(ref) {
		return nil, fmt.Errorf("--encrypt %s: want gcpkms://projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>", storage.Redact(spec))
	}
	w, err := forKey(context.Background(), ref)
	if err != nil {
		return nil, err
	}
	return envelope.NewRecipient(spec, Stanza, w), nil
}

// API is the part of the KMS client used, for tests to replace.
type API interface {
	Encrypt(ctx context.Context, req *kmspb.EncryptRequest, opts ...gax.CallOption) (*kmspb.EncryptResponse, error)
	Decrypt(ctx context.Context, req *kmspb.DecryptRequest, opts ...gax.CallOption) (*kmspb.DecryptResponse, error)
}

var (
	clientMu sync.Mutex
	client   API
)

// getClient returns the process's KMS client, made on first use.
func getClient(ctx context.Context) (API, error) {
	clientMu.Lock()
	defer clientMu.Unlock()
	if client != nil {
		return client, nil
	}
	c, err := NewClient(ctx)
	if err != nil {
		return nil, err
	}
	client = c
	return client, nil
}

func forKey(ctx context.Context, ref string) (envelope.Wrapper, error) {
	c, err := getClient(ctx)
	if err != nil {
		return nil, err
	}
	return wrapper{api: c, ref: ref}, nil
}

// keyOf strips the key version from a key name: Decrypt takes the key, and
// KMS picks the version that wrapped.
func keyOf(name string) string {
	if i := strings.Index(name, "/cryptoKeyVersions/"); i >= 0 {
		return name[:i]
	}
	return name
}

// wrapper implements envelope.Wrapper over Cloud KMS, wrapping with the key ref.
type wrapper struct {
	api API
	ref string
}

func (w wrapper) Wrap(ctx context.Context, key []byte, c envelope.Context) (string, []byte, error) {
	out, err := w.api.Encrypt(ctx, &kmspb.EncryptRequest{
		Name:                        w.ref,
		Plaintext:                   key,
		AdditionalAuthenticatedData: c.Bytes(),
	})
	if err != nil {
		return "", nil, err
	}
	return keyOf(w.ref), out.Ciphertext, nil
}

func (w wrapper) Unwrap(ctx context.Context, ref string, wrapped []byte, c envelope.Context) ([]byte, error) {
	out, err := w.api.Decrypt(ctx, &kmspb.DecryptRequest{
		Name:                        keyOf(ref),
		Ciphertext:                  wrapped,
		AdditionalAuthenticatedData: c.Bytes(),
	})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}
