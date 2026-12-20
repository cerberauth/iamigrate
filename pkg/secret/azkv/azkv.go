// Package azkv registers the azkv:// secret reference scheme, for the secrets
// of Azure Key Vault.
//
//	azkv://acme-vault/iamigrate-auth0-token                 the current version
//	azkv://acme-vault/iamigrate-auth0-token/0123abcd...     a pinned version
//	azkv://acme-vault/iamigrate-auth0#token                 a key of a JSON secret
//	azkv://acme-vault.vault.azure.cn/iamigrate-auth0-token  a vault of a sovereign cloud
//
// The vault is its name, or its host name (and port, for an emulator). The
// part after # selects a key of a secret whose value is a JSON object.
// Credentials come from DefaultAzureCredential (environment, workload
// identity, managed identity, Azure CLI); reading needs the "get" permission
// on secrets (Key Vault Secrets User).
package azkv

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/cerberauth/iamigrate/pkg/secret"
)

// Scheme is the reference scheme this package registers.
const Scheme = "azkv"

func init() { secret.Register(Scheme, resolve) }

// API is the part of the Key Vault client used, for tests to replace.
type API interface {
	GetSecret(ctx context.Context, name, version string, o *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error)
}

// NewClient makes the Key Vault client of a vault URL, with
// DefaultAzureCredential. Tests replace it.
var NewClient = func(vaultURL string) (API, error) {
	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("credentials: %w", err)
	}
	c, err := azsecrets.NewClient(vaultURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("creating the client: %w", err)
	}
	return c, nil
}

var (
	mu      sync.Mutex
	clients = map[string]API{}
)

func clientFor(vaultURL string) (API, error) {
	mu.Lock()
	defer mu.Unlock()
	if c, ok := clients[vaultURL]; ok {
		return c, nil
	}
	c, err := NewClient(vaultURL)
	if err != nil {
		return nil, err
	}
	clients[vaultURL] = c
	return c, nil
}

func resolve(ctx context.Context, ref string) (string, error) {
	rest := strings.TrimPrefix(ref, Scheme+"://")
	rest, key, _ := strings.Cut(rest, "#")
	vault, path, _ := strings.Cut(rest, "/")
	name, version, _ := strings.Cut(path, "/")
	if vault == "" || name == "" || strings.Contains(version, "/") {
		return "", fmt.Errorf("want azkv://<vault>/<secret>[/<version>][#key]")
	}
	if !strings.ContainsAny(vault, ".:") {
		vault += ".vault.azure.net"
	}
	c, err := clientFor("https://" + vault)
	if err != nil {
		return "", err
	}
	out, err := c.GetSecret(ctx, name, version, nil)
	if err != nil {
		return "", fmt.Errorf("reading %s/%s: %w", vault, name, err)
	}
	if out.Value == nil {
		return "", fmt.Errorf("reading %s/%s: the secret has no value", vault, name)
	}
	return secret.SelectKey(*out.Value, key, vault+"/"+name)
}
