package cmd

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/sapcdc"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/lifecycle"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/spf13/cobra"
)

// sapCDCFlags are the site and application key flags of the SAP Customer
// Data Cloud connector.
type sapCDCFlags struct {
	apiKey, dataCenter, userKey, secret string
}

func (f *sapCDCFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.apiKey, "api-key", "", "site API key (or $SAP_CDC_API_KEY; sap-cdc)")
	cmd.Flags().StringVar(&f.dataCenter, "data-center", "", "site data center, e.g. eu1 or us1 (or $SAP_CDC_DATA_CENTER; sap-cdc)")
	cmd.Flags().StringVar(&f.userKey, "user-key", "", "application userKey (or $SAP_CDC_USER_KEY; sap-cdc)")
	cmd.Flags().StringVar(&f.secret, "secret", "", "application secret, or a secret reference to it (or $SAP_CDC_SECRET; sap-cdc)")
}

// given reports whether any flag is set.
func (f sapCDCFlags) given() bool { return f != sapCDCFlags{} }

// client builds a client from the flags, falling back to the environment.
func (f sapCDCFlags) client() (*sapcdc.Client, error) {
	key, err := secret.ResolveLenient(context.Background(), flagOrEnv(f.secret, "SAP_CDC_SECRET"))
	if err != nil {
		return nil, fmt.Errorf("--secret: %w", err)
	}
	apiKey, dataCenter, userKey := flagOrEnv(f.apiKey, "SAP_CDC_API_KEY"), flagOrEnv(f.dataCenter, "SAP_CDC_DATA_CENTER"), flagOrEnv(f.userKey, "SAP_CDC_USER_KEY")
	if apiKey == "" || dataCenter == "" || userKey == "" || key == "" {
		return nil, fmt.Errorf("--api-key, --data-center, --user-key and --secret (or $SAP_CDC_API_KEY, $SAP_CDC_DATA_CENTER, $SAP_CDC_USER_KEY and $SAP_CDC_SECRET) are required")
	}
	return sapcdc.NewClient(dataCenter, apiKey, userKey, key)
}

func newImportSAPCDCCmd() *cobra.Command {
	var (
		mappingPath, in, reportPath string
		upsert                      bool
		auth                        sapCDCFlags
	)
	cmd := &cobra.Command{
		Use:   sapcdc.Name,
		Short: "Import a CMF file into SAP Customer Data Cloud with accounts.importFullAccount",
		RunE: func(cmd *cobra.Command, _ []string) error {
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
			if err := checkImportMapping(cmd.Context(), m, sapcdc.Name, in); err != nil {
				return err
			}
			upsert = importprep.Upsert(m, upsert)
			if _, err := lifecycle.ImportBefore(ctx, sapcdc.Name, "", upsert); err != nil {
				return err
			}
			report, err := sapcdc.New(client).Import(ctx, r, m, connector.ImportOptions{Upsert: upsert})
			bar.Done()
			if err != nil {
				return err
			}
			if err := conflicts(m, sapcdc.Name, &report); err != nil {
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
			recordImport(ctx, sapcdc.Name, report)
			printImportSummary(cmd.OutOrStdout(), report, reportPath, upsert)
			return lifecycle.ImportAfter(ctx, report)
		},
	}
	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	cmd.Flags().BoolVar(&upsert, "upsert", false, "overwrite the fields of accounts the site already has instead of failing them")
	auth.register(cmd)
	cmd.Flags().StringVar(&reportPath, "report", "", "import-report.json output path (default: alongside --in)")
	cmd.Flags().StringVar(&mappingPath, "mapping", "", "mapping.yaml path: its target_fields and transforms (optional)")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func newDiffSAPCDCCmd() *cobra.Command {
	var (
		in   string
		auth sapCDCFlags
	)
	cmd := &cobra.Command{
		Use:   sapcdc.Name,
		Short: "Reconcile a CMF file against a SAP Customer Data Cloud site",
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := auth.client()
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
			report, err := sapcdc.New(client).Verify(ctx, r)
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
	auth.register(cmd)
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func newRollbackSAPCDCCmd() *cobra.Command {
	var (
		flags rollbackFlags
		auth  sapCDCFlags
	)
	cmd := &cobra.Command{
		Use:   sapcdc.Name,
		Short: "Delete the users of a CMF file from a SAP Customer Data Cloud site, by UID",
		RunE: func(cmd *cobra.Command, _ []string) error {
			client, err := auth.client()
			if err != nil {
				return err
			}
			return runRollback(cmd, flags, sapcdc.Name, sapcdc.New(client))
		},
	}
	flags.register(cmd)
	auth.register(cmd)
	return cmd
}
