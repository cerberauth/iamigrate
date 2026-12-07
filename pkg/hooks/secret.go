package hooks

import (
	"fmt"
	"os"
	"strings"

	"github.com/cerberauth/x/fsx"
)

// ReadSecret reads a credential a handler needs from the environment variable
// env or the file path, whichever is set, never from hooks.yaml itself, so
// the file can be shared and the secret never lands on a persisted job. what
// names the credential in errors.
func ReadSecret(what, env, path string) (string, error) {
	if (env == "") == (path == "") {
		return "", fmt.Errorf("%s: exactly one of its _env and _file is required", what)
	}
	if env != "" {
		s := os.Getenv(env)
		if s == "" {
			return "", fmt.Errorf("%s: $%s is not set", what, env)
		}
		return s, nil
	}
	b, err := fsx.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s: reading %s: %w", what, path, err)
	}
	s := strings.TrimRight(string(b), "\r\n")
	if s == "" {
		return "", fmt.Errorf("%s: %s is empty", what, path)
	}
	return s, nil
}
