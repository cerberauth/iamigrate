package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/connector/cognito"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/lifecycle"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/getargvio/argvio-go"
	"github.com/spf13/cobra"
)

func newImportCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "import", Short: "Import CMF identities into a target"}
	addHooksFlag(cmd)
	addCryptoFlags(cmd)
	cmd.PersistentFlags().String("verifiers", "", "verifiers.jsonl output path of the lazy strategies (default: alongside --in)")
	cmd.AddCommand(newImportAuth0Cmd())
	cmd.AddCommand(newImportKratosCmd())
	cmd.AddCommand(newImportKeycloakCmd())
	cmd.AddCommand(newImportFirebaseCmd())
	cmd.AddCommand(newImportCognitoCmd())
	cmd.AddCommand(newImportSCIMCmd())
	cmd.AddCommand(newImportSAPCDCCmd())
	for _, app := range appsource.TargetNames() {
		cmd.AddCommand(newImportAppCmd(app))
	}
	return cmd
}

func newImportAuth0Cmd() *cobra.Command {
	var (
		in           string
		mappingPath  string
		connectionID string
		connection   string
		upsert       bool
		reportPath   string
		auth         auth0Flags
	)

	cmd := &cobra.Command{
		Use:   auth0.Name,
		Short: "Chunk, submit, poll, and import a CMF file into an Auth0 tenant",
		RunE: func(cmd *cobra.Command, args []string) error {
			client, err := auth.client()
			if err != nil {
				return err
			}

			m := mapping.Mapping{ConnectionID: connectionID}
			if mappingPath != "" {
				var err error
				m, err = mapping.Load(mappingPath)
				if err != nil {
					return err
				}
				if connectionID != "" {
					m.ConnectionID = connectionID
				}
			}

			// An explicit --connection-id (or mapping.yaml's connection_id)
			// needs no extra scope; resolving by name, or picking the only
			// database connection, needs read:connections.
			if connection != "" || m.ConnectionID == "" {
				id, err := auth0.ResolveConnectionID(cmd.Context(), client, connection)
				if err != nil {
					return fmt.Errorf("%w; pass --connection-id (or set connection_id in mapping.yaml), or --connection to pick one by name", err)
				}
				m.ConnectionID = id
			}

			if err := connector.VerifyFile(cmd.Context(), in); err != nil {
				return err
			}
			r, err := cmf.OpenFile(cmd.Context(), in)
			if err != nil {
				return err
			}
			defer r.Close()

			upsert = importprep.Upsert(m, upsert)
			opts := connector.ImportOptions{ConnectionID: m.ConnectionID, Upsert: upsert}

			dir := storage.Dir(in)
			if orgs, err := loadOrganizations(cmd.Context(), dir); err == nil {
				opts.Organizations = orgs
			}
			if roles, err := loadRoles(cmd.Context(), dir); err == nil {
				opts.Roles = roles
			}

			target := auth0.New(client)

			ctx, bar := startProgress(cmd)
			defer bar.Done()
			bar.Stage("importing users", countUsers(cmd.Context(), bar, in))
			if err := checkImportMapping(cmd.Context(), m, auth0.Name, in); err != nil {
				return err
			}
			if opts.ConnectionID, err = lifecycle.ImportBefore(ctx, auth0.Name, opts.ConnectionID, upsert); err != nil {
				return err
			}
			m.ConnectionID = opts.ConnectionID
			report, err := target.Import(ctx, r, m, opts)
			bar.Done()
			if err != nil {
				return err
			}

			if err := conflicts(m, auth0.Name, &report); err != nil {
				return err
			}
			b, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			if reportPath == "" {
				reportPath = storage.Join(dir, "import-report.json")
			}
			if err := storage.WriteFileAs(cmd.Context(), reportPath, b, storage.RoleReport); err != nil {
				return err
			}
			if err := writeVerifiers(cmd, report, in); err != nil {
				return err
			}

			recordImport(ctx, auth0.Name, report)
			printImportSummary(cmd.OutOrStdout(), report, reportPath, upsert)
			return lifecycle.ImportAfter(ctx, report)
		},
	}

	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	cmd.Flags().StringVar(&mappingPath, "mapping", "", "mapping.yaml path (optional)")
	cmd.Flags().StringVar(&connectionID, "connection-id", "", "Auth0 database connection ID")
	cmd.Flags().StringVar(&connection, "connection", "", "Auth0 database connection name (needs read:connections; default: the tenant's only database connection)")
	cmd.Flags().BoolVar(&upsert, "upsert", false, "allow re-running this import against existing users")
	auth.register(cmd)
	cmd.Flags().StringVar(&reportPath, "report", "", "import-report.json output path (default: alongside --in)")
	_ = cmd.MarkFlagRequired("in")
	cmd.MarkFlagsMutuallyExclusive("connection-id", "connection")
	return cmd
}

func newImportKratosCmd() *cobra.Command {
	var (
		mappingPath string
		in          string
		schemaID    string
		adminURL    string
		reportPath  string
		upsert      bool
	)

	cmd := &cobra.Command{
		Use:   kratos.Name,
		Short: "Create Ory Kratos identities from a CMF file via the Admin API",
		RunE: func(cmd *cobra.Command, args []string) error {
			var m mapping.Mapping
			if mappingPath != "" {
				var err error
				if m, err = mapping.Load(mappingPath); err != nil {
					return err
				}
			}
			if adminURL == "" {
				adminURL = os.Getenv("KRATOS_ADMIN_URL")
			}
			if adminURL == "" {
				return fmt.Errorf("--admin-url (or $KRATOS_ADMIN_URL) is required")
			}

			if err := connector.VerifyFile(cmd.Context(), in); err != nil {
				return err
			}
			r, err := cmf.OpenFile(cmd.Context(), in)
			if err != nil {
				return err
			}
			defer r.Close()

			client := kratos.NewClient(adminURL)
			target := kratos.New(client, schemaID)

			ctx, bar := startProgress(cmd)
			defer bar.Done()
			bar.Stage("importing users", countUsers(cmd.Context(), bar, in))
			if err := checkImportMapping(cmd.Context(), m, kratos.Name, in); err != nil {
				return err
			}
			upsert = importprep.Upsert(m, upsert)
			if _, err := lifecycle.ImportBefore(ctx, kratos.Name, "", upsert); err != nil {
				return err
			}
			opts := connector.ImportOptions{Upsert: upsert, Merge: importprep.Merge(m)}
			report, err := target.Import(ctx, r, m, opts)
			bar.Done()
			if err != nil {
				return err
			}

			if err := resolveConflicts(ctx, m, target, &report, opts, in); err != nil {
				return err
			}
			b, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			if reportPath == "" {
				reportPath = storage.Join(storage.Dir(in), "import-report.json")
			}
			if err := storage.WriteFileAs(cmd.Context(), reportPath, b, storage.RoleReport); err != nil {
				return err
			}
			if err := writeVerifiers(cmd, report, in); err != nil {
				return err
			}

			recordImport(ctx, kratos.Name, report)
			printImportSummary(cmd.OutOrStdout(), report, reportPath, false)
			return lifecycle.ImportAfter(ctx, report)
		},
	}

	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	cmd.Flags().BoolVar(&upsert, "upsert", false, "replace identities that already exist with the incoming ones instead of failing them")
	cmd.Flags().StringVar(&schemaID, "schema-id", "default", "Kratos identity schema ID to create identities against")
	cmd.Flags().StringVar(&adminURL, "admin-url", "", "Kratos Admin API base URL (or $KRATOS_ADMIN_URL)")
	cmd.Flags().StringVar(&reportPath, "report", "", "import-report.json output path (default: alongside --in)")
	cmd.Flags().StringVar(&mappingPath, "mapping", "", "mapping.yaml path: its target_fields and transforms (optional)")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func newImportKeycloakCmd() *cobra.Command {
	var (
		mappingPath string
		in          string
		reportPath  string
		upsert      bool
		auth        keycloakFlags
	)

	cmd := &cobra.Command{
		Use:   keycloak.Name,
		Short: "Create Keycloak users from a CMF file via the Admin API",
		RunE: func(cmd *cobra.Command, args []string) error {
			var m mapping.Mapping
			if mappingPath != "" {
				var err error
				if m, err = mapping.Load(mappingPath); err != nil {
					return err
				}
			}
			client, err := auth.client()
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
			if err := checkImportMapping(cmd.Context(), m, keycloak.Name, in); err != nil {
				return err
			}
			upsert = importprep.Upsert(m, upsert)
			if _, err := lifecycle.ImportBefore(ctx, keycloak.Name, "", upsert); err != nil {
				return err
			}
			target := keycloak.New(client)
			opts := connector.ImportOptions{Upsert: upsert, Merge: importprep.Merge(m)}
			report, err := target.Import(ctx, r, m, opts)
			bar.Done()
			if err != nil {
				return err
			}

			if err := resolveConflicts(ctx, m, target, &report, opts, in); err != nil {
				return err
			}
			b, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			if reportPath == "" {
				reportPath = storage.Join(storage.Dir(in), "import-report.json")
			}
			if err := storage.WriteFileAs(cmd.Context(), reportPath, b, storage.RoleReport); err != nil {
				return err
			}
			if err := writeVerifiers(cmd, report, in); err != nil {
				return err
			}

			recordImport(ctx, keycloak.Name, report)
			printImportSummary(cmd.OutOrStdout(), report, reportPath, false)
			return lifecycle.ImportAfter(ctx, report)
		},
	}

	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	auth.register(cmd)
	cmd.Flags().BoolVar(&upsert, "upsert", false, "replace users that already exist with the incoming ones instead of failing them")
	cmd.Flags().StringVar(&reportPath, "report", "", "import-report.json output path (default: alongside --in)")
	cmd.Flags().StringVar(&mappingPath, "mapping", "", "mapping.yaml path: its target_fields and transforms (optional)")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func newImportFirebaseCmd() *cobra.Command {
	var (
		mappingPath string
		in          string
		upsert      bool
		reportPath  string
		auth        firebaseFlags
	)

	cmd := &cobra.Command{
		Use:   firebase.Name,
		Short: "Create Firebase Authentication users from a CMF file via the Identity Toolkit API",
		RunE: func(cmd *cobra.Command, args []string) error {
			var m mapping.Mapping
			if mappingPath != "" {
				var err error
				if m, err = mapping.Load(mappingPath); err != nil {
					return err
				}
			}
			client, err := auth.client()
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
			if err := checkImportMapping(cmd.Context(), m, firebase.Name, in); err != nil {
				return err
			}
			if _, err := lifecycle.ImportBefore(ctx, firebase.Name, "", upsert); err != nil {
				return err
			}
			upsert = importprep.Upsert(m, upsert)
			report, err := firebase.New(client).Import(ctx, r, m, connector.ImportOptions{Upsert: upsert})
			bar.Done()
			if err != nil {
				return err
			}

			if err := conflicts(m, firebase.Name, &report); err != nil {
				return err
			}
			b, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			if reportPath == "" {
				reportPath = storage.Join(storage.Dir(in), "import-report.json")
			}
			if err := storage.WriteFileAs(cmd.Context(), reportPath, b, storage.RoleReport); err != nil {
				return err
			}
			if err := writeVerifiers(cmd, report, in); err != nil {
				return err
			}

			recordImport(ctx, firebase.Name, report)
			printImportSummary(cmd.OutOrStdout(), report, reportPath, upsert)
			return lifecycle.ImportAfter(ctx, report)
		},
	}

	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	cmd.Flags().BoolVar(&upsert, "upsert", false, "overwrite existing users with the same uid instead of failing them")
	auth.register(cmd)
	cmd.Flags().StringVar(&reportPath, "report", "", "import-report.json output path (default: alongside --in)")
	cmd.Flags().StringVar(&mappingPath, "mapping", "", "mapping.yaml path: its target_fields and transforms (optional)")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func newImportCognitoCmd() *cobra.Command {
	var (
		mappingPath string
		in          string
		upsert      bool
		reportPath  string
		auth        cognitoFlags
	)

	cmd := &cobra.Command{
		Use:   cognito.Name,
		Short: "Create AWS Cognito user pool users from a CMF file via the admin API (no passwords: users reset theirs)",
		RunE: func(cmd *cobra.Command, args []string) error {
			var m mapping.Mapping
			if mappingPath != "" {
				var err error
				if m, err = mapping.Load(mappingPath); err != nil {
					return err
				}
			}
			client, err := auth.client()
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
			if err := checkImportMapping(cmd.Context(), m, cognito.Name, in); err != nil {
				return err
			}
			if _, err := lifecycle.ImportBefore(ctx, cognito.Name, "", upsert); err != nil {
				return err
			}
			upsert = importprep.Upsert(m, upsert)
			report, err := cognito.New(client).Import(ctx, r, m, connector.ImportOptions{Upsert: upsert})
			bar.Done()
			if err != nil {
				return err
			}

			if err := conflicts(m, cognito.Name, &report); err != nil {
				return err
			}
			b, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				return err
			}
			if reportPath == "" {
				reportPath = storage.Join(storage.Dir(in), "import-report.json")
			}
			if err := storage.WriteFileAs(cmd.Context(), reportPath, b, storage.RoleReport); err != nil {
				return err
			}
			if err := writeVerifiers(cmd, report, in); err != nil {
				return err
			}

			printImportSummary(cmd.OutOrStdout(), report, reportPath, upsert)
			return lifecycle.ImportAfter(ctx, report)
		},
	}

	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	cmd.Flags().BoolVar(&upsert, "upsert", false, "update users the pool already has instead of failing them")
	auth.register(cmd)
	cmd.Flags().StringVar(&reportPath, "report", "", "import-report.json output path (default: alongside --in)")
	cmd.Flags().StringVar(&mappingPath, "mapping", "", "mapping.yaml path: its target_fields and transforms (optional)")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

// printImportSummary prints the import totals, then one line per failure
// code. Users that already exist in the target are counted apart from real
// failures, with a hint on how to update them.
func printImportSummary(w io.Writer, report connector.ImportReport, reportPath string, upsert bool) {
	duplicated := 0
	failedByCode := map[string]int{}
	for _, f := range report.Failed {
		if f.Code == auth0.DuplicatedUserCode {
			duplicated++
			continue
		}
		failedByCode[f.Code]++
	}
	failed := len(report.Failed) - duplicated

	if duplicated == 0 {
		fmt.Fprintf(w, "imported: %d succeeded, %d failed -> report %s\n", len(report.Succeeded), failed, reportPath)
	} else {
		fmt.Fprintf(w, "imported: %d succeeded, %d already exist, %d failed -> report %s\n",
			len(report.Succeeded), duplicated, failed, reportPath)
		if upsert {
			fmt.Fprintf(w, "  %d already exist: left over in Auth0's user store outside this connection; delete them via the Connection Users endpoint and re-import\n", duplicated)
		} else {
			fmt.Fprintf(w, "  %d already exist: not updated; re-run with --upsert to update them\n", duplicated)
		}
	}

	codes := make([]string, 0, len(failedByCode))
	for code := range failedByCode {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	for _, code := range codes {
		fmt.Fprintf(w, "  %d failed: %s\n", failedByCode[code], code)
	}
	if n := len(report.Upserted); n > 0 {
		fmt.Fprintf(w, "  %d updated (replaced, already existed)\n", n)
	}
	if n := len(report.Merged); n > 0 {
		fmt.Fprintf(w, "  %d updated (merged, already existed)\n", n)
	}
	if n := len(report.Skipped); n > 0 {
		fmt.Fprintf(w, "  %d skipped (see the report)\n", n)
	}
}

func loadOrganizations(ctx context.Context, dir string) ([]cmf.Organization, error) {
	f, err := storage.Open(ctx, storage.Join(dir, cmf.OrganizationsFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return cmf.ReadOrganizations(f)
}

func loadRoles(ctx context.Context, dir string) ([]cmf.Role, error) {
	f, err := storage.Open(ctx, storage.Join(dir, cmf.RolesFile))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return cmf.ReadRoles(f)
}

// Import metrics, declared in the Argvio catalog: how many users each import
// run handled, by target and result, zeros included. Failure codes come from
// the target's API, so they are reduced to "duplicated" or "failed".
var importUsers = argvio.NewValue("import.users", argvio.WithUnit(argvio.UnitCount), argvio.Dims("target", "result"))

func recordImport(ctx context.Context, target string, report connector.ImportReport) {
	duplicated := 0
	for _, f := range report.Failed {
		if f.Code == auth0.DuplicatedUserCode {
			duplicated++
		}
	}
	importUsers.Record(ctx, float64(len(report.Succeeded)), target, "succeeded")
	importUsers.Record(ctx, float64(duplicated), target, "duplicated")
	importUsers.Record(ctx, float64(len(report.Failed)-duplicated), target, "failed")
}
