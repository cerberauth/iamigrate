package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/lifecycle"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/spf13/cobra"
)

// envTargetDSN is where an application target's DSN is read from. It isn't
// $SQL_DSN, for an import never to write to the database an export just read.
const envTargetDSN = "TARGET_SQL_DSN"

// appTargetFlags are the database flags of the application targets.
type appTargetFlags struct {
	driver, dsn, dsnFile, tablePrefix string
	tables                            map[string]string
}

func (f *appTargetFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.driver, "driver", "", "database engine: "+strings.Join(sqlsource.Engines(), "|")+" (required)")
	cmd.Flags().StringVar(&f.dsn, "dsn", "", "DSN of the application's database, in the engine's own syntax, or a secret reference to it (or $"+envTargetDSN+", or --dsn-file)")
	cmd.Flags().StringVar(&f.dsnFile, "dsn-file", "", "file holding the database DSN, e.g. a mounted secret")
	cmd.Flags().StringVar(&f.tablePrefix, "table-prefix", "", "prefix of the application's table names")
	cmd.Flags().StringToStringVar(&f.tables, "table", nil, "a table the application has under another name, as name=renamed (repeatable)")
}

// target returns the application's connector, its database not reached yet.
func (f appTargetFlags) target(app string) (*appsource.Target, error) {
	if _, err := sqlsource.Lookup(f.driver); err != nil {
		return nil, fmt.Errorf("target database engine: %w", err)
	}
	dsn, err := resolveDSN(f.dsn, f.dsnFile, envTargetDSN)
	if err != nil {
		return nil, err
	}
	return appsource.NewTarget(app, appsource.TargetOptions{Driver: f.driver, DSN: dsn, TablePrefix: f.tablePrefix, Tables: f.tables})
}

// parseTables reads the name=renamed pairs of a job's tables.
func parseTables(v string) (map[string]string, error) {
	if v == "" {
		return nil, nil
	}
	tables := map[string]string{}
	for pair := range strings.SplitSeq(v, ",") {
		name, renamed, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, fmt.Errorf("param %q: %q is not a name=renamed pair", paramTargetTables, pair)
		}
		tables[strings.TrimSpace(name)] = strings.TrimSpace(renamed)
	}
	return tables, nil
}

func newImportAppCmd(app string) *cobra.Command {
	var (
		mappingPath, in, reportPath string
		upsert                      bool
		db                          appTargetFlags
	)
	cmd := &cobra.Command{
		Use:   app,
		Short: "Import a CMF file into the database of a " + app + " application",
		RunE: func(cmd *cobra.Command, _ []string) error {
			var m mapping.Mapping
			if mappingPath != "" {
				var err error
				if m, err = mapping.Load(mappingPath); err != nil {
					return err
				}
			}
			target, err := db.target(app)
			if err != nil {
				return err
			}
			if err := connector.VerifyFile(cmd.Context(), in); err != nil {
				return err
			}
			r, err := cmf.OpenFile(cmd.Context(), in)
			if err != nil {
				return err
			}
			defer r.Close()

			ctx, bar := startProgress(cmd)
			defer bar.Done()
			bar.Stage("importing users", countUsers(cmd.Context(), bar, in))
			if err := checkImportMapping(cmd.Context(), m, app, in); err != nil {
				return err
			}
			upsert = importprep.Upsert(m, upsert)
			if _, err := lifecycle.ImportBefore(ctx, app, "", upsert); err != nil {
				return err
			}
			if reportPath == "" {
				reportPath = storage.Join(storage.Dir(in), "import-report.json")
			}
			ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
			defer stop()
			// A second signal doesn't wait for the user being written.
			context.AfterFunc(ctx, stop)
			report, err := target.Import(ctx, r, m, connector.ImportOptions{Upsert: upsert})
			bar.Done()
			if err != nil {
				return errors.Join(err, writePartialReport(cmd, report, reportPath))
			}
			if err := conflicts(m, app, &report); err != nil {
				return err
			}
			b, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			if err := storage.WriteFileAs(cmd.Context(), reportPath, b, storage.RoleReport); err != nil {
				return err
			}
			recordImport(ctx, app, report)
			printImportSummary(cmd.OutOrStdout(), report, reportPath, upsert)
			return lifecycle.ImportAfter(ctx, report)
		},
	}
	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	cmd.Flags().BoolVar(&upsert, "upsert", false, "update the users the application already has, their password included, instead of failing them")
	db.register(cmd)
	cmd.Flags().StringVar(&reportPath, "report", "", "import-report.json output path (default: alongside --in)")
	cmd.Flags().StringVar(&mappingPath, "mapping", "", "mapping.yaml path: its target_fields, transforms and providers (optional)")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

// writePartialReport writes the report of an import that stopped halfway: the
// users it created are in the database, and rollback needs it to tell them
// from the others. It has a name of its own, for the report of the next run
// not to replace it.
func writePartialReport(cmd *cobra.Command, report connector.ImportReport, reportPath string) error {
	if len(report.Succeeded) == 0 {
		return nil
	}
	b, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	path := strings.TrimSuffix(reportPath, ".json") + ".partial-" + time.Now().UTC().Format("20060102T150405.000Z") + ".json"
	if err := storage.WriteFileAs(cmd.Context(), path, b, storage.RoleReport); err != nil {
		return err
	}
	fmt.Fprintf(cmd.ErrOrStderr(), "import stopped: %d users were already imported -> report %s, which rollback needs to delete them\n", len(report.Succeeded), path)
	return nil
}

func newDiffAppCmd(app string) *cobra.Command {
	var (
		in string
		db appTargetFlags
	)
	cmd := &cobra.Command{
		Use:   app,
		Short: "Reconcile a CMF file against the database of a " + app + " application",
		RunE: func(cmd *cobra.Command, _ []string) error {
			target, err := db.target(app)
			if err != nil {
				return err
			}
			r, closeFn, err := openReader(cmd.Context(), in)
			if err != nil {
				return err
			}
			defer closeFn()

			ctx, bar := startProgress(cmd)
			defer bar.Done()
			bar.Stage("checking users", countUsers(cmd.Context(), bar, in))
			if ctx, err = verifyOptions(cmd, ctx); err != nil {
				return err
			}
			report, err := target.Verify(ctx, r)
			bar.Done()
			if err != nil {
				return err
			}
			printDiffReport(cmd, report)
			fail, err := lifecycle.VerifyAfter(ctx, report, false)
			if err != nil {
				return err
			}
			if fail {
				return fmt.Errorf("diff failed: the %s hook failed it", hooks.VerifyAfter)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	db.register(cmd)
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func newRollbackAppCmd(app string) *cobra.Command {
	var (
		flags rollbackFlags
		db    appTargetFlags
	)
	cmd := &cobra.Command{
		Use:   app,
		Short: "Delete the users of a CMF file from the database of a " + app + " application",
		RunE: func(cmd *cobra.Command, _ []string) error {
			target, err := db.target(app)
			if err != nil {
				return err
			}
			return runRollback(cmd, flags, app, target)
		},
	}
	flags.register(cmd)
	db.register(cmd)
	// Without it, the users who were there before the import can't be told
	// from the ones it created.
	cmd.Flag("report").Usage = "import-report.json of the import to undo: only the users it created are deleted"
	_ = cmd.MarkFlagRequired("report")
	return cmd
}
