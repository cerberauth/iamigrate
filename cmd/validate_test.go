package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/stretchr/testify/require"
)

func TestProblemString(t *testing.T) {
	p := connector.Problem{SourceID: "u1", Field: "username", Rule: "length must be 1-15 characters", Value: "toolongusername"}
	require.Equal(t, `u1: username length must be 1-15 characters (value="toolongusername")`, p.String())
}

func TestValidateCountsNonPortablePasswordsAsResets(t *testing.T) {
	in := filepath.Join(t.TempDir(), "users.cmf.jsonl")
	require.NoError(t, os.WriteFile(in, []byte(`{"cmf_version":"1.1","source_id":"u1","emails":[{"value":"a@example.com"}],`+
		`"password":{"algorithm":"sha512","hash":{"value":"$S$x","encoding":"utf8"},"portable":false}}`+"\n"), 0o600))

	stdout, _, err := runRootCmd(t, "validate", "--target", "kratos", "--in", in)
	require.NoError(t, err)
	require.Contains(t, stdout, "0 problem(s)")
	require.Contains(t, stdout, "1 user(s) have a password that can't be imported")
}
