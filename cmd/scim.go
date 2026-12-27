package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/scim"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/lifecycle"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/spf13/cobra"
)

// scimFlags are the provider and credential flags of the SCIM connector:
// either a bearer token, or an OAuth client the tokens are obtained with.
type scimFlags struct {
	url, token, tokenURL, clientID, clientSecret string
	scopes                                       []string
}

func (f *scimFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.url, "url", "", "SCIM base URL, e.g. https://example.com/scim/v2 (or $SCIM_URL)")
	cmd.Flags().StringVar(&f.token, "token", "", "bearer token, or a secret reference to it (or $SCIM_TOKEN)")
	cmd.Flags().StringVar(&f.tokenURL, "token-url", "", "OAuth token endpoint, to get tokens with a client's credentials (or $SCIM_TOKEN_URL)")
	cmd.Flags().StringVar(&f.clientID, "client-id", "", "OAuth client ID (or $SCIM_CLIENT_ID)")
	cmd.Flags().StringVar(&f.clientSecret, "client-secret", "", "OAuth client secret, or a secret reference to it (or $SCIM_CLIENT_SECRET)")
	cmd.Flags().StringSliceVar(&f.scopes, "scope", nil, "OAuth scopes to ask for, comma-separated")
}

// client builds a SCIM client from the flags, falling back to the
// environment.
func (f scimFlags) client() (*scim.Client, error) {
	base := flagOrEnv(f.url, "SCIM_URL")
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		return nil, errors.New("--url (or $SCIM_URL) must be the provider's SCIM base URL")
	}
	token := f.token
	if f.clientID == "" && f.clientSecret == "" {
		token = flagOrEnv(token, "SCIM_TOKEN")
	}
	if token != "" {
		if secret.IsRef(token) {
			// Resolved when a request is sent, and again when refused.
			c := scim.NewClient(base, "")
			c.HTTP.Transport = secret.BearerTransport{Base: c.HTTP.Transport, Credential: token}
			return c, nil
		}
		return scim.NewClient(base, token), nil
	}
	tokenURL := flagOrEnv(f.tokenURL, "SCIM_TOKEN_URL")
	id := flagOrEnv(f.clientID, "SCIM_CLIENT_ID")
	clientSecret, err := secret.ResolveLenient(context.Background(), flagOrEnv(f.clientSecret, "SCIM_CLIENT_SECRET"))
	if err != nil {
		return nil, fmt.Errorf("--client-secret: %w", err)
	}
	if tokenURL == "" || id == "" || clientSecret == "" {
		return nil, errors.New("--token (or $SCIM_TOKEN), or --token-url, --client-id and --client-secret (or $SCIM_TOKEN_URL, $SCIM_CLIENT_ID, $SCIM_CLIENT_SECRET), is required")
	}
	return scim.NewClientCredentialsClient(base, tokenURL, id, clientSecret, f.scopes), nil
}

// runSCIMImport imports the users at in, and the organizations and roles next
// to them, into the provider.
func runSCIMImport(cmd *cobra.Command, auth scimFlags, in, mappingPath, reportPath string, upsert bool) error {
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
	if err := checkImportMapping(cmd.Context(), m, scim.Name, in); err != nil {
		return err
	}
	upsert = importprep.Upsert(m, upsert)
	if _, err := lifecycle.ImportBefore(ctx, scim.Name, "", upsert); err != nil {
		return err
	}
	opts := connector.ImportOptions{Upsert: upsert}
	dir, err := connector.ReadDirectory(ctx, storage.Dir(in))
	if err != nil {
		return err
	}
	opts.Organizations, opts.Roles = dir.Organizations, dir.Roles

	report, err := scim.New(client).Import(ctx, r, m, opts)
	bar.Done()
	if err != nil {
		return err
	}
	if err := conflicts(m, scim.Name, &report); err != nil {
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
	recordImport(ctx, scim.Name, report)
	printImportSummary(cmd.OutOrStdout(), report, reportPath, upsert)
	return lifecycle.ImportAfter(ctx, report)
}

func newImportSCIMCmd() *cobra.Command {
	var (
		mappingPath, in, reportPath string
		upsert                      bool
		auth                        scimFlags
	)
	cmd := &cobra.Command{
		Use:   scim.Name,
		Short: "Create users and groups in a SCIM 2.0 provider from a CMF file (no passwords: users reset theirs)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runSCIMImport(cmd, auth, in, mappingPath, reportPath, upsert)
		},
	}
	cmd.Flags().StringVar(&in, "in", "", "CMF users.cmf.jsonl[.gz] path (gzip detected automatically)")
	cmd.Flags().BoolVar(&upsert, "upsert", false, "replace users the provider already has instead of failing them")
	auth.register(cmd)
	cmd.Flags().StringVar(&reportPath, "report", "", "import-report.json output path (default: alongside --in)")
	cmd.Flags().StringVar(&mappingPath, "mapping", "", "mapping.yaml path (optional)")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func newDiffSCIMCmd() *cobra.Command {
	var (
		in   string
		auth scimFlags
	)
	cmd := &cobra.Command{
		Use:   scim.Name,
		Short: "Reconcile a CMF file against a SCIM 2.0 provider",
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
			report, err := scim.New(client).Verify(ctx, r)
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
