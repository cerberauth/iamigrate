// Package gcpsm registers the gcpsm:// secret reference scheme, for Google
// Cloud Secret Manager.
//
//	gcpsm://projects/acme/secrets/iamigrate/versions/latest        the latest version
//	gcpsm://projects/acme/secrets/iamigrate/versions/3             a pinned version
//	gcpsm://projects/acme/secrets/iamigrate#auth0_token            the latest, a key of a JSON secret
//
// A version is a number, an alias such as latest, and defaults to latest. The
// part after # selects a key of a secret whose value is a JSON object.
// Credentials are Application Default Credentials (GOOGLE_APPLICATION_CREDENTIALS,
// Workload Identity, the metadata server); reading needs
// roles/secretmanager.secretAccessor on the secret.
package gcpsm

import (
	"context"
	"fmt"
	"hash/crc32"
	"regexp"
	"strings"
	"sync"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/googleapis/gax-go/v2"
)

// Scheme is the reference scheme this package registers.
const Scheme = "gcpsm"

// name is a secret, optionally with a version: the project is an ID or a
// number.
var name = regexp.MustCompile(`^projects/[^/]+/secrets/[^/]+(/versions/[^/]+)?$`)

func init() { secret.Register(Scheme, resolve) }

// API is the part of the Secret Manager client used, for tests to replace.
type API interface {
	AccessSecretVersion(ctx context.Context, req *secretmanagerpb.AccessSecretVersionRequest, opts ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
}

// NewClient makes the Secret Manager client, with Application Default
// Credentials. Tests replace it.
var NewClient = func(ctx context.Context) (API, error) {
	c, err := secretmanager.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("creating the Secret Manager client: %w", err)
	}
	return c, nil
}

var (
	mu     sync.Mutex
	client API
)

func getClient(ctx context.Context) (API, error) {
	mu.Lock()
	defer mu.Unlock()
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

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func resolve(ctx context.Context, ref string) (string, error) {
	rest := strings.TrimPrefix(ref, Scheme+"://")
	rest, key, _ := strings.Cut(rest, "#")
	if !name.MatchString(rest) {
		return "", fmt.Errorf("want gcpsm://projects/<project>/secrets/<secret>[/versions/<version>][#key]")
	}
	if !strings.Contains(rest, "/versions/") {
		rest += "/versions/latest"
	}
	c, err := getClient(ctx)
	if err != nil {
		return "", err
	}
	out, err := c.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: rest})
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", rest, err)
	}
	data := out.GetPayload().GetData()
	if sum := out.GetPayload().DataCrc32C; sum != nil && int64(crc32.Checksum(data, castagnoli)) != *sum {
		return "", fmt.Errorf("reading %s: the payload doesn't match its checksum", rest)
	}
	return secret.SelectKey(string(data), key, rest)
}
