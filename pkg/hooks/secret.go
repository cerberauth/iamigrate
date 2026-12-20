package hooks

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/cerberauth/x/fsx"
)

// ReadSecret reads a credential a handler needs from the environment variable
// env or the file path, whichever is set, never from hooks.yaml itself, so
// the file can be shared and the secret never lands on a persisted job. what
// names the credential in errors. What it reads may itself be a secret
// reference (vault://..., see package secret), resolved here.
func ReadSecret(what, env, path string) (string, error) {
	if (env == "") == (path == "") {
		return "", fmt.Errorf("%s: exactly one of its _env and _file is required", what)
	}
	if env != "" {
		s := os.Getenv(env)
		if s == "" {
			return "", fmt.Errorf("%s: $%s is not set", what, env)
		}
		return resolveRef(what, s)
	}
	b, err := fsx.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: reading %s: %w", what, path, err)
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" {
		return "", fmt.Errorf("%s: %s is empty", what, path)
	}
	return resolveRef(what, s)
}

// resolveRef resolves s if it is a reference of a registered scheme. A value
// that is a URL itself (an amqp:// connection string) stays what it is.
func resolveRef(what, s string) (string, error) {
	v, err := secret.ResolveLenient(context.Background(), s)
	if err != nil {
		return "", fmt.Errorf("%s: %w", what, err)
	}
	return v, nil
}
