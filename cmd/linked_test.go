package cmd

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/stretchr/testify/require"
)

func linkedUsersFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "users.cmf.jsonl")
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()
	w := cmf.NewPlainWriter(f)
	require.NoError(t, w.WriteUser(cmf.User{
		SourceID: "u1", Emails: []cmf.Contact{{Value: "a@example.com"}},
		LinkedIdentities: []cmf.LinkedIdentity{{Kind: cmf.LinkLocal, SourceID: "old", Username: "ada"}},
		Provenance:       cmf.Provenance{SourceConnector: "test", ExportedAt: time.Now()},
	}))
	return path
}

func TestLinkedIdentitiesNeedAStrategy(t *testing.T) {
	in := linkedUsersFile(t)
	out, _, err := runRootCmd(t, "validate", "--target", "kratos", "--in", in)
	require.ErrorContains(t, err, "1 problem(s)")
	require.Contains(t, out, "set strategies.identity.linked")

	_, _, err = runRootCmd(t, "import", "kratos", "--in", in, "--admin-url", "http://127.0.0.1:1")
	require.ErrorContains(t, err, "1 user(s) have local linked identities (u1)")
}

func TestRollbackIncludesSplitUsers(t *testing.T) {
	reqs, err := rollbackRequests(t.Context(), linkedUsersFile(t), &connector.ImportReport{
		Succeeded: []string{"u1", "old"}, TargetIDs: map[string]string{"u1": "t1", "old": "t2"},
	})
	require.NoError(t, err)
	require.Len(t, reqs, 2)
	require.Equal(t, "old", reqs[1].User.SourceID)
	require.Equal(t, "t2", reqs[1].TargetID)
}
