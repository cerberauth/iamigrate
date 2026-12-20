// Package azurekeyvault registers the azurekeyvault:// recipient of
// --encrypt: files are encrypted with a random data key, wrapped by an Azure
// Key Vault key.
//
//	--encrypt azurekeyvault://acme-vault/iamigrate-key
//	--encrypt azurekeyvault://acme-vault/iamigrate-key/<version>
//	--encrypt azurekeyvault://acme-vault.vault.azure.net/iamigrate-key
//
// The vault is its name, or its host name (and port, for an emulator) for a
// sovereign cloud. The key must
// be an RSA key (software or HSM-backed), with the wrapKey and unwrapKey
// operations: the data key is wrapped with RSA-OAEP-256, so the key material
// never leaves Key Vault. Credentials come from DefaultAzureCredential
// (environment, workload identity, managed identity, Azure CLI). Reading needs
// no flag: the file's header names the key.
//
// Key Vault's RSA wrap takes no associated data, so the binding to the file's
// role and job is made on the client: the wrapped payload is the data key
// followed by the SHA-256 of that context, and an unwrap whose header names
// another role or job than the wrap is refused.
package azurekeyvault

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"filippo.io/age"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/iamigrate/pkg/storage/envelope"
)

// Scheme is the --encrypt scheme, and Stanza the type of the header stanza
// holding the wrapped key.
const (
	Scheme = "azurekeyvault"
	Stanza = "azurekeyvault"
)

const algorithm = azkeys.EncryptionAlgorithmRSAOAEP256

func init() {
	storage.RegisterRecipientScheme(Scheme, parse)
	storage.RegisterIdentityFactory(func(ctx context.Context) age.Identity {
		return envelope.NewIdentity(ctx, Stanza, func(_ context.Context, ref string) (envelope.Wrapper, error) {
			return forKey(ref)
		})
	})
}

func parse(spec string) (storage.Recipient, error) {
	ref, opts, err := envelope.SplitSpec(spec, Scheme)
	if err != nil {
		return nil, fmt.Errorf("--encrypt %s: %w", storage.Redact(spec), err)
	}
	if len(opts) > 0 {
		return nil, fmt.Errorf("--encrypt %s: azurekeyvault takes no options", storage.Redact(spec))
	}
	vault, rest, _ := strings.Cut(ref, "/")
	if vault == "" || rest == "" || strings.Count(rest, "/") > 1 {
		return nil, fmt.Errorf("--encrypt %s: want azurekeyvault://<vault>/<key>[/<version>]", storage.Redact(spec))
	}
	if !strings.ContainsAny(vault, ".:") {
		vault += ".vault.azure.net"
	}
	w, err := forKey("https://" + vault + "/keys/" + rest)
	if err != nil {
		return nil, err
	}
	return envelope.NewRecipient(spec, Stanza, w), nil
}

// API is the part of the Key Vault client used, for tests to replace.
type API interface {
	WrapKey(ctx context.Context, name, version string, p azkeys.KeyOperationParameters, o *azkeys.WrapKeyOptions) (azkeys.WrapKeyResponse, error)
	UnwrapKey(ctx context.Context, name, version string, p azkeys.KeyOperationParameters, o *azkeys.UnwrapKeyOptions) (azkeys.UnwrapKeyResponse, error)
}

// NewClient makes the Key Vault client of a vault URL, with
// DefaultAzureCredential. Tests replace it.
var NewClient = func(vaultURL string) (API, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("azurekeyvault: credentials: %w", err)
	}
	c, err := azkeys.NewClient(vaultURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("azurekeyvault: creating the client: %w", err)
	}
	return c, nil
}

var (
	clientsMu sync.Mutex
	clients   = map[string]API{}
)

// keyID is a key identifier URL, https://<vault>/keys/<name>[/<version>].
type keyID struct{ vaultURL, name, version string }

func parseKeyID(ref string) (keyID, error) {
	u, err := url.Parse(ref)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return keyID{}, fmt.Errorf("azurekeyvault: %q is not a key identifier", storage.Redact(ref))
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "keys" {
		return keyID{}, fmt.Errorf("azurekeyvault: %q is not a key identifier", storage.Redact(ref))
	}
	k := keyID{vaultURL: "https://" + u.Host, name: parts[1]}
	if len(parts) == 3 {
		k.version = parts[2]
	}
	return k, nil
}

func forKey(ref string) (envelope.Wrapper, error) {
	k, err := parseKeyID(ref)
	if err != nil {
		return nil, err
	}
	clientsMu.Lock()
	defer clientsMu.Unlock()
	c, ok := clients[k.vaultURL]
	if !ok {
		if c, err = NewClient(k.vaultURL); err != nil {
			return nil, err
		}
		clients[k.vaultURL] = c
	}
	return wrapper{api: c, key: k}, nil
}

// wrapper implements envelope.Wrapper over Key Vault, wrapping with its key.
type wrapper struct {
	api API
	key keyID
}

// binding is the digest of the context a data key is wrapped with.
func binding(c envelope.Context) []byte {
	sum := sha256.Sum256(c.Bytes())
	return sum[:]
}

func (w wrapper) Wrap(ctx context.Context, key []byte, c envelope.Context) (string, []byte, error) {
	alg := algorithm
	out, err := w.api.WrapKey(ctx, w.key.name, w.key.version, azkeys.KeyOperationParameters{
		Algorithm: &alg,
		Value:     append(append([]byte(nil), key...), binding(c)...),
	}, nil)
	if err != nil {
		return "", nil, err
	}
	// The key version that wrapped, so the unwrap names it.
	ref := w.key.vaultURL + "/keys/" + w.key.name
	if out.KID != nil {
		ref = string(*out.KID)
	} else if w.key.version != "" {
		ref += "/" + w.key.version
	}
	return ref, out.Result, nil
}

func (w wrapper) Unwrap(ctx context.Context, ref string, wrapped []byte, c envelope.Context) ([]byte, error) {
	k, err := parseKeyID(ref)
	if err != nil {
		return nil, err
	}
	alg := algorithm
	out, err := w.api.UnwrapKey(ctx, k.name, k.version, azkeys.KeyOperationParameters{Algorithm: &alg, Value: wrapped}, nil)
	if err != nil {
		return nil, err
	}
	n := len(out.Result) - sha256.Size
	if n <= 0 {
		return nil, errors.New("the unwrapped key is too short to hold its binding")
	}
	if subtle.ConstantTimeCompare(out.Result[n:], binding(c)) != 1 {
		return nil, errors.New("the wrapped key is bound to another role or job than the file's header names")
	}
	return out.Result[:n], nil
}
