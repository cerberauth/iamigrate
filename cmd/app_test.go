package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/stretchr/testify/require"
)

func drupalDB(t *testing.T) string {
	t.Helper()
	return sqliteDB(t,
		`CREATE TABLE users_field_data (uid INTEGER, name TEXT, mail TEXT, pass TEXT, status INTEGER,
			preferred_langcode TEXT, access INTEGER, default_langcode INTEGER)`,
		`INSERT INTO users_field_data VALUES (1, 'jane', 'jane@example.com', '', 1, 'en', 0, 1)`,
	)
}

func TestExportApp(t *testing.T) {
	t.Setenv(envSQLDSN, drupalDB(t))
	out := filepath.Join(t.TempDir(), "out")
	stdout, _, err := runRootCmd(t, "export", "--source", "drupal", "--driver", "sqlite", "--out", out)
	require.NoError(t, err)
	require.Contains(t, stdout, "exported 1 users")
	_, err = os.Stat(filepath.Join(out, "users.cmf.jsonl.gz"))
	require.NoError(t, err)
}

func TestAppSecret(t *testing.T) {
	t.Setenv(envSQLDSN, "app.db")
	t.Setenv(envAppSecret, "from-env")
	f := sqlFlags{driver: "sqlite"}
	o, err := f.appOptions("prestashop")
	require.NoError(t, err)
	require.Equal(t, "from-env", o.Secret)
	o, err = f.appOptions("drupal")
	require.NoError(t, err)
	require.Empty(t, o.Secret)

	_, _, err = runRootCmd(t, "export", "--source", "sql", "--driver", "sqlite", "--query", "SELECT 1", "--app-secret", "x", "--out", t.TempDir())
	require.ErrorContains(t, err, "--app-secret only applies")
}

func TestExportAppFlagErrors(t *testing.T) {
	db := drupalDB(t)
	t.Setenv(envSQLDSN, "")
	for name, c := range map[string]struct {
		args []string
		err  string
	}{
		"no driver":       {[]string{"--source", "drupal", "--dsn", db}, "a driver is required"},
		"directory query": {[]string{"--source", "drupal", "--driver", "sqlite", "--dsn", db, "--roles-query", "SELECT 1"}, "only apply to --source sql"},
		"bad prefix":      {[]string{"--source", "drupal", "--driver", "sqlite", "--dsn", db, "--table-prefix", "a b"}, "--table-prefix"},
		"wrong prefix":    {[]string{"--source", "drupal", "--driver", "sqlite", "--dsn", db, "--table-prefix", "x_"}, "no such table"},
		"prefix for sql":  {[]string{"--source", "sql", "--driver", "sqlite", "--dsn", db, "--table-prefix", "x_"}, "--table-prefix only applies to"},
		"other source":    {[]string{"--source", "kratos", "--table-prefix", "x_"}, "only apply to --source sql, "},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := runRootCmd(t, append([]string{"export", "--out", t.TempDir()}, c.args...)...)
			require.ErrorContains(t, err, c.err)
		})
	}
}

func TestJobSourceApp(t *testing.T) {
	db := drupalDB(t)
	t.Setenv(envSQLDSN, db)
	mappingFile := filepath.Join(t.TempDir(), "mapping.yaml")
	require.NoError(t, os.WriteFile(mappingFile, []byte("target: kratos\n"), 0o600))
	src, opts, err := jobSource(&jobs.Job{Params: map[string]string{
		jobs.ParamSource: "drupal", paramDriver: "sqlite", paramTablePrefix: "d_", paramSourceMapping: mappingFile,
	}})
	require.NoError(t, err)
	require.Equal(t, "drupal", src.Name())
	o := opts.(appsource.ExportOptions)
	require.Equal(t, db, o.DSN)
	require.Equal(t, "d_", *o.TablePrefix)
	require.Equal(t, "kratos", o.Mapping.Target)

	_, _, err = jobSource(&jobs.Job{Params: map[string]string{jobs.ParamSource: "drupal"}})
	require.ErrorContains(t, err, "a driver is required")
}
