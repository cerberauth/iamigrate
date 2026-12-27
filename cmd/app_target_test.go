package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/require"
)

func TestAppTargetImportDiffAndRollback(t *testing.T) {
	const table = `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, encrypted_password TEXT, confirmed_at TEXT)`
	source := sqliteDB(t, table, `INSERT INTO users VALUES (7, 'jane@example.com', '', '2024-01-01')`)
	t.Setenv(envSQLDSN, source)
	out := t.TempDir()
	_, _, err := runRootCmd(t, "export", "--source", "devise", "--driver", "sqlite", "--out", out)
	require.NoError(t, err)
	in := filepath.Join(out, "users.cmf.jsonl.gz")
	_, _, err = runRootCmd(t, "validate", "--target", "devise", "--in", in)
	require.NoError(t, err)

	// The source's DSN is never the target's.
	_, _, err = runRootCmd(t, "import", "devise", "--driver", "sqlite", "--in", in)
	require.ErrorContains(t, err, "$"+envTargetDSN)

	t.Setenv(envTargetDSN, sqliteDB(t, table))
	stdout, _, err := runRootCmd(t, "import", "devise", "--driver", "sqlite", "--in", in)
	require.NoError(t, err)
	require.Contains(t, stdout, "1 succeeded, 0 failed")
	_, _, err = runRootCmd(t, "diff", "devise", "--driver", "sqlite", "--in", in)
	require.NoError(t, err)

	// A user an upsert updated was there before: rollback leaves it alone.
	report := filepath.Join(out, "import-report.json")
	first, err := os.ReadFile(report)
	require.NoError(t, err)
	_, _, err = runRootCmd(t, "import", "devise", "--driver", "sqlite", "--in", in, "--upsert")
	require.NoError(t, err)
	stdout, _, err = runRootCmd(t, "rollback", "devise", "--driver", "sqlite", "--in", in, "--report", report, "--yes")
	require.NoError(t, err)
	require.Contains(t, stdout, "deleted 0")
	require.NoError(t, os.WriteFile(report, first, 0o600))
	stdout, _, err = runRootCmd(t, "rollback", "devise", "--driver", "sqlite", "--in", in, "--report", report, "--yes")
	require.NoError(t, err)
	require.Contains(t, stdout, "deleted 1")
}

func TestAppTargetFlagErrors(t *testing.T) {
	t.Setenv(envTargetDSN, "")
	_, _, err := runRootCmd(t, "rollback", "devise", "--driver", "sqlite", "--in", "x", "--yes")
	require.ErrorContains(t, err, `"report" not set`)
	for _, sub := range []string{"import", "diff", "rollback"} {
		_, _, err := runRootCmd(t, sub, "devise", "--in", "x", "--report", "x")
		require.ErrorContains(t, err, "a driver is required", sub)
		_, _, err = runRootCmd(t, sub, "devise", "--driver", "sqlite", "--in", "x", "--report", "x")
		require.ErrorContains(t, err, "a DSN is required", sub)
	}
	_, _, err = runRootCmd(t, "import", "devise", "--driver", "sqlite", "--dsn", "x", "--table", "nope=x", "--in", "x")
	require.ErrorContains(t, err, "has no table")
}

// An import that stops halfway tells which users rollback can delete, and
// running it again doesn't lose them.
func TestAppTargetInterruptedImport(t *testing.T) {
	dir := t.TempDir()
	in, mapped := filepath.Join(dir, "users.cmf.jsonl"), filepath.Join(dir, "mapping.yaml")
	require.NoError(t, os.WriteFile(mapped, []byte("target_fields:\n  - {cmf: app_metadata.plan, target: columns.plan, transform: lowercase}\n"), 0o600))
	var buf bytes.Buffer
	w := cmf.NewWriter(&buf)
	for i := range 101 {
		id := "u" + strconv.Itoa(i)
		u := cmf.User{CMFVersion: cmf.Version, SourceID: id, Emails: []cmf.Contact{{Value: id + "@example.com"}}}
		if i == 100 {
			// No transform takes an object: the second batch fails whole.
			u.AppMetadata = map[string]any{"plan": map[string]any{"name": "pro"}}
		}
		require.NoError(t, w.WriteUser(u))
	}
	require.NoError(t, w.Close())
	require.NoError(t, os.WriteFile(in, buf.Bytes(), 0o600))
	t.Setenv(envTargetDSN, sqliteDB(t, `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, encrypted_password TEXT, plan TEXT)`)+"?_pragma=synchronous(off)")

	report := filepath.Join(dir, "import-report.json")
	_, stderr, err := runRootCmd(t, "import", "devise", "--driver", "sqlite", "--in", in, "--mapping", mapped)
	require.ErrorContains(t, err, "target field")
	require.Contains(t, stderr, "100 users were already imported")
	partial, err := filepath.Glob(filepath.Join(dir, "import-report.partial-*.json"))
	require.NoError(t, err)
	require.Len(t, partial, 1)

	stdout, _, err := runRootCmd(t, "import", "devise", "--driver", "sqlite", "--in", in)
	require.NoError(t, err)
	require.Contains(t, stdout, "1 succeeded, 100 failed")
	for path, deleted := range map[string]string{partial[0]: "deleted 100,", report: "deleted 1,"} {
		stdout, _, err = runRootCmd(t, "rollback", "devise", "--driver", "sqlite", "--in", in, "--report", path, "--yes")
		require.NoError(t, err)
		require.Contains(t, stdout, deleted)
	}
}

func TestAppTargetJob(t *testing.T) {
	t.Setenv(envTargetDSN, "target.db")
	params := map[string]string{
		jobs.ParamTarget: "devise", paramTargetDriver: "sqlite", paramTargetTables: "users=members", paramTargetTablePrefix: "app_",
	}
	c, err := jobTarget(&jobs.Job{Params: params})
	require.NoError(t, err)
	require.Equal(t, "devise", c.Name())
	require.IsType(t, &appsource.Target{}, c)
	params[paramTargetTables] = "users"
	_, err = jobTarget(&jobs.Job{Params: params})
	require.ErrorContains(t, err, "name=renamed")
}
