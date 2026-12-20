// Package awskms registers the awskms:// recipient of --encrypt: files are
// encrypted with a random data key, wrapped by an AWS KMS key.
//
//	--encrypt awskms://alias/iamigrate
//	--encrypt awskms://arn:aws:kms:eu-west-1:111122223333:key/1234abcd-...
//	--encrypt awskms://1234abcd-12ab-34cd-56ef-1234567890ab?region=eu-west-1
//
// The key is a key ID, an alias or an ARN. Credentials and the region come
// from the AWS SDK's default chain (environment, shared config, IRSA, instance
// profile); `region=` in the spec overrides the region, and the KMS endpoint
// is $AWS_ENDPOINT_URL_KMS (or $AWS_ENDPOINT_URL), to reach an emulator.
//
// The data key is wrapped and unwrapped by KMS (Encrypt and Decrypt): the key
// material never leaves it. The wrap is bound, through the KMS encryption
// context, to the role of the file (users, passwords, ...) and to the job that
// wrote it, so key policies can require them and a wrapped key can't be moved
// to another kind of file. Reading needs kms:Decrypt on the key, and no flag:
// the file's header names the key.
package awskms

import (
	"context"
	"fmt"
	"sync"

	"filippo.io/age"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/iamigrate/pkg/storage/envelope"
)

// Scheme is the --encrypt scheme, and Stanza the type of the header stanza
// holding the wrapped key.
const (
	Scheme = "awskms"
	Stanza = "awskms"
)

func init() {
	storage.RegisterRecipientScheme(Scheme, parse)
	storage.RegisterIdentityFactory(func(ctx context.Context) age.Identity {
		return envelope.NewIdentity(ctx, Stanza, func(ctx context.Context, ref string) (envelope.Wrapper, error) {
			return forKey(ctx, ref, "")
		})
	})
}

func parse(spec string) (storage.Recipient, error) {
	ref, opts, err := envelope.SplitSpec(spec, Scheme)
	if err != nil {
		return nil, fmt.Errorf("--encrypt %s: %w", storage.Redact(spec), err)
	}
	for k := range opts {
		if k != "region" {
			return nil, fmt.Errorf("--encrypt %s: unknown option %q (supported: region)", storage.Redact(spec), k)
		}
	}
	w, err := forKey(context.Background(), ref, opts["region"])
	if err != nil {
		return nil, err
	}
	return envelope.NewRecipient(spec, Stanza, w), nil
}

// API is the part of the KMS client used, for tests to replace.
type API interface {
	Encrypt(ctx context.Context, in *kms.EncryptInput, opts ...func(*kms.Options)) (*kms.EncryptOutput, error)
	Decrypt(ctx context.Context, in *kms.DecryptInput, opts ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// NewClient is how a KMS client is made for a region (empty: the SDK's). Tests
// replace it.
var NewClient = func(ctx context.Context, region string) (API, error) {
	cfg, err := config.LoadDefaultConfig(ctx, regionOption(region))
	if err != nil {
		return nil, fmt.Errorf("awskms: loading the AWS configuration: %w", err)
	}
	return kms.NewFromConfig(cfg), nil
}

func regionOption(region string) config.LoadOptionsFunc {
	return func(o *config.LoadOptions) error {
		if region != "" {
			o.Region = region
		}
		return nil
	}
}

var (
	clientsMu sync.Mutex
	clients   = map[string]API{}
)

// client returns the KMS client of region, made once.
func client(ctx context.Context, region string) (API, error) {
	clientsMu.Lock()
	defer clientsMu.Unlock()
	if c, ok := clients[region]; ok {
		return c, nil
	}
	c, err := NewClient(ctx, region)
	if err != nil {
		return nil, err
	}
	clients[region] = c
	return c, nil
}

// forKey returns the wrapper of key ref. An ARN names its region, which then
// wins over region, since only the key's own region can unwrap.
func forKey(ctx context.Context, ref, region string) (envelope.Wrapper, error) {
	if a, err := arn.Parse(ref); err == nil && a.Region != "" {
		region = a.Region
	}
	c, err := client(ctx, region)
	if err != nil {
		return nil, err
	}
	return wrapper{api: c, ref: ref}, nil
}

// wrapper implements envelope.Wrapper over KMS, wrapping with the key ref.
type wrapper struct {
	api API
	ref string
}

func (w wrapper) Wrap(ctx context.Context, key []byte, c envelope.Context) (string, []byte, error) {
	out, err := w.api.Encrypt(ctx, &kms.EncryptInput{
		KeyId:             aws.String(w.ref),
		Plaintext:         key,
		EncryptionContext: c.Map(),
	})
	if err != nil {
		return "", nil, err
	}
	// The key's full ARN, whatever the spec called it by: an alias or an ID
	// is resolved in the region of the client, and the ARN is not.
	return aws.ToString(out.KeyId), out.CiphertextBlob, nil
}

func (w wrapper) Unwrap(ctx context.Context, ref string, wrapped []byte, c envelope.Context) ([]byte, error) {
	out, err := w.api.Decrypt(ctx, &kms.DecryptInput{
		KeyId:             aws.String(ref),
		CiphertextBlob:    wrapped,
		EncryptionContext: c.Map(),
	})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}
