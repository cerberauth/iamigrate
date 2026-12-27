package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/cerberauth/x/fsx"
	"github.com/spf13/cobra"
)

// envAppSecret is where an application source's secret is read from when
// --app-secret doesn't give it, as job params never hold it.
const envAppSecret = "APP_SECRET"

// envSQLDSN is where the sql source's DSN is read from when no flag gives
// it, as job params never hold it.
const envSQLDSN = "SQL_DSN"

// sqlFlags configures the sql source.
type sqlFlags struct {
	driver, dsn, dsnFile                                    string
	query, organizationsQuery, rolesQuery, membershipsQuery string
	tablePrefix, appSecret                                  string
	// tablePrefixSet tells an empty --table-prefix from none.
	tablePrefixSet bool
}

func (f *sqlFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.driver, "driver", "", "database engine: "+strings.Join(sqlsource.Engines(), "|")+" (required; sql and application sources)")
	cmd.Flags().StringVar(&f.dsn, "dsn", "", "database DSN, in the engine's own syntax, or a secret reference to it (or $"+envSQLDSN+", or --dsn-file; sql and application sources)")
	cmd.Flags().StringVar(&f.dsnFile, "dsn-file", "", "file holding the database DSN, e.g. a mounted secret (sql and application sources)")
	cmd.Flags().StringVar(&f.query, "query", "", "SQL selecting the users, one row each, or @file.sql (sql source; application sources: replaces the built-in query, returning the same columns), or a WHERE clause narrowing the accounts (sap-cdc source)")
	cmd.Flags().StringVar(&f.organizationsQuery, "organizations-query", "", "SQL selecting the organizations, or @file.sql, mapped by the organizations section of --mapping (sql source)")
	cmd.Flags().StringVar(&f.rolesQuery, "roles-query", "", "SQL selecting the roles, or @file.sql, mapped by the roles section of --mapping (sql source)")
	cmd.Flags().StringVar(&f.membershipsQuery, "memberships-query", "", "SQL selecting the memberships (user_id, organization, role), or @file.sql, joined into the users (sql source)")
	cmd.Flags().StringVar(&f.tablePrefix, "table-prefix", "", "prefix of the application's table names, when not the one it installs with (application sources)")
	cmd.Flags().StringVar(&f.appSecret, "app-secret", "", "the application's own secret its password hashes depend on, or a secret reference to it (or $"+envAppSecret+"; prestashop source: _COOKIE_KEY_; devise source: config.pepper)")
}

// given reports whether any sql source flag is set.
func (f sqlFlags) given() bool {
	return f != sqlFlags{}
}

// databaseOptions returns the engine and DSN the flags name, and the
// --query, read from its file.
func (f sqlFlags) databaseOptions() (sqlsource.ExportOptions, error) {
	if _, err := sqlsource.Lookup(f.driver); err != nil {
		return sqlsource.ExportOptions{}, fmt.Errorf("--driver: %w", err)
	}
	dsn, err := resolveDSN(f.dsn, f.dsnFile, envSQLDSN)
	if err != nil {
		return sqlsource.ExportOptions{}, err
	}
	opts := sqlsource.ExportOptions{Driver: f.driver, DSN: dsn}
	if opts.Query, err = readQuery(f.query); err != nil {
		return opts, fmt.Errorf("--query: %w", err)
	}
	return opts, nil
}

// options checks the flags and returns the export options they describe,
// the DSN resolved.
func (f sqlFlags) options() (sqlsource.ExportOptions, error) {
	if f.appSecret != "" {
		return sqlsource.ExportOptions{}, fmt.Errorf("--app-secret only applies to application sources")
	}
	if f.tablePrefixSet {
		return sqlsource.ExportOptions{}, fmt.Errorf("--table-prefix only applies to --source %s", strings.Join(appsource.Names(), ", "))
	}
	opts, err := f.databaseOptions()
	if err != nil {
		return opts, err
	}
	for _, q := range []struct {
		flag, value string
		into        *string
	}{
		{"--organizations-query", f.organizationsQuery, &opts.OrganizationsQuery},
		{"--roles-query", f.rolesQuery, &opts.RolesQuery},
		{"--memberships-query", f.membershipsQuery, &opts.MembershipsQuery},
	} {
		if *q.into, err = readQuery(q.value); err != nil {
			return opts, fmt.Errorf("%s: %w", q.flag, err)
		}
	}
	if strings.TrimSpace(opts.Query) == "" {
		return opts, errors.New("--query is required for --source sql")
	}
	return opts, nil
}

// appOptions returns the export options of an application source.
func (f sqlFlags) appOptions(app string) (appsource.ExportOptions, error) {
	if f.organizationsQuery != "" || f.rolesQuery != "" || f.membershipsQuery != "" {
		return appsource.ExportOptions{}, fmt.Errorf("--organizations-query, --roles-query and --memberships-query only apply to --source %s", sqlsource.Name)
	}
	db, err := f.databaseOptions()
	if err != nil {
		return appsource.ExportOptions{}, err
	}
	opts := appsource.ExportOptions{Driver: db.Driver, DSN: db.DSN, Query: db.Query}
	if f.tablePrefixSet {
		opts.TablePrefix = &f.tablePrefix
	}
	secretValue := f.appSecret
	if secretValue == "" && appsource.TakesSecret(app) {
		secretValue = os.Getenv(envAppSecret)
	}
	if opts.Secret, err = secret.ResolveLenient(context.Background(), secretValue); err != nil {
		return opts, fmt.Errorf("--app-secret: %w", err)
	}
	return opts, nil
}

// resolveDSN returns the DSN given by flag, else read from file, else from the
// environment variable env.
func resolveDSN(flag, file, env string) (string, error) {
	if flag != "" && file != "" {
		return "", errors.New("--dsn and --dsn-file are mutually exclusive")
	}
	if file != "" {
		b, err := fsx.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("--dsn-file: %w", err)
		}
		flag = strings.TrimSpace(string(b))
	}
	if flag == "" {
		flag = os.Getenv(env)
	}
	if flag == "" {
		return "", fmt.Errorf("a DSN is required: --dsn, --dsn-file or $%s", env)
	}
	// A DSN is a URL itself: only a reference of a registered scheme is
	// resolved, whichever of the three it came from.
	dsn, err := secret.ResolveLenient(context.Background(), flag)
	if err != nil {
		return "", fmt.Errorf("DSN: %w", err)
	}
	return dsn, nil
}

// readQuery returns q, or the content of the file it names as @path.
func readQuery(q string) (string, error) {
	path, ok := strings.CutPrefix(q, "@")
	if !ok {
		return q, nil
	}
	b, err := fsx.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
