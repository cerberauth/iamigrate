package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/connector/cognito"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/lifecycle"
	"github.com/spf13/cobra"
)

func newDiffCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "diff", Short: "Reconcile a CMF file against a live target"}
	addHooksFlag(cmd)
	addIdentityFlag(cmd)
	addVerifyFlags(cmd)
	cmd.AddCommand(newDiffAuth0Cmd())
	cmd.AddCommand(newDiffKratosCmd())
	cmd.AddCommand(newDiffKeycloakCmd())
	cmd.AddCommand(newDiffFirebaseCmd())
	cmd.AddCommand(newDiffCognitoCmd())
	cmd.AddCommand(newDiffSCIMCmd())
	cmd.AddCommand(newDiffSAPCDCCmd())
	for _, app := range appsource.TargetNames() {
		cmd.AddCommand(newDiffAppCmd(app))
	}
	return cmd
}

func newDiffAuth0Cmd() *cobra.Command {
	var (
		in   string
		auth auth0Flags
	)

	cmd := &cobra.Command{
		Use:   auth0.Name,
		Short: "Reconcile a CMF file against a live Auth0 tenant",
		RunE: func(cmd *cobra.Command, args []string) error {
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
			report, err := auth0.New(client).Verify(ctx, r)
			bar.Done()
			if err != nil {
				return err
			}
			printDiffReport(cmd, report)
			// Unlike a job's verify, diff only reports drift: it fails on it
			// only when a verify.after hook says so.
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

func newDiffKratosCmd() *cobra.Command {
	var (
		in       string
		adminURL string
	)

	cmd := &cobra.Command{
		Use:   kratos.Name,
		Short: "Reconcile a CMF file against a live Ory Kratos instance",
		RunE: func(cmd *cobra.Command, args []string) error {
			if adminURL == "" {
				adminURL = os.Getenv("KRATOS_ADMIN_URL")
			}
			if adminURL == "" {
				return fmt.Errorf("--admin-url (or $KRATOS_ADMIN_URL) is required")
			}

			r, closeFn, err := openReader(cmd.Context(), in)
			if err != nil {
				return err
			}
			defer closeFn()

			client := kratos.NewClient(adminURL)
			ctx, bar := startProgress(cmd)
			defer bar.Done()
			bar.Stage("checking users", countUsers(cmd.Context(), bar, in))
			if ctx, err = verifyOptions(cmd, ctx); err != nil {
				return err
			}
			report, err := kratos.New(client, "").Verify(ctx, r)
			bar.Done()
			if err != nil {
				return err
			}
			printDiffReport(cmd, report)
			// Unlike a job's verify, diff only reports drift: it fails on it
			// only when a verify.after hook says so.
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
	cmd.Flags().StringVar(&adminURL, "admin-url", "", "Kratos Admin API base URL (or $KRATOS_ADMIN_URL)")
	_ = cmd.MarkFlagRequired("in")
	return cmd
}

func newDiffKeycloakCmd() *cobra.Command {
	var (
		in   string
		auth keycloakFlags
	)

	cmd := &cobra.Command{
		Use:   keycloak.Name,
		Short: "Reconcile a CMF file against a live Keycloak realm",
		RunE: func(cmd *cobra.Command, args []string) error {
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
			report, err := keycloak.New(client).Verify(ctx, r)
			bar.Done()
			if err != nil {
				return err
			}
			printDiffReport(cmd, report)
			// Unlike a job's verify, diff only reports drift: it fails on it
			// only when a verify.after hook says so.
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

func newDiffFirebaseCmd() *cobra.Command {
	var (
		in   string
		auth firebaseFlags
	)

	cmd := &cobra.Command{
		Use:   firebase.Name,
		Short: "Reconcile a CMF file against a live Firebase project",
		RunE: func(cmd *cobra.Command, args []string) error {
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
			report, err := firebase.New(client).Verify(ctx, r)
			bar.Done()
			if err != nil {
				return err
			}
			printDiffReport(cmd, report)
			// Unlike a job's verify, diff only reports drift: it fails on it
			// only when a verify.after hook says so.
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

func newDiffCognitoCmd() *cobra.Command {
	var (
		in   string
		auth cognitoFlags
	)

	cmd := &cobra.Command{
		Use:   cognito.Name,
		Short: "Reconcile a CMF file against a live Cognito user pool",
		RunE: func(cmd *cobra.Command, args []string) error {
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
			report, err := cognito.New(client).Verify(ctx, r)
			bar.Done()
			if err != nil {
				return err
			}
			printDiffReport(cmd, report)
			// Unlike a job's verify, diff only reports drift: it fails on it
			// only when a verify.after hook says so.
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

// openReader opens the CMF users file at in, a path, a URI or a wildcard
// over the parts of a split export.
func openReader(ctx context.Context, in string) (*cmf.Reader, func(), error) {
	r, err := cmf.OpenFile(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	return r, func() { r.Close() }, nil
}

func printDiffReport(cmd *cobra.Command, report connector.DiffReport) {
	fmt.Fprintf(cmd.OutOrStdout(), "users in CMF: %d, found in target: %d\n", report.SourceCount, report.TargetCount)
	fmt.Fprintf(cmd.OutOrStdout(), "missing in target: %d, attribute drift: %d, no identifier: %d\n",
		len(report.MissingInTarget), len(report.AttributeDrift), len(report.NoIdentifier))
	for _, id := range report.MissingInTarget {
		fmt.Fprintln(cmd.OutOrStdout(), " missing:", id)
	}
	for _, d := range report.AttributeDrift {
		fmt.Fprintln(cmd.OutOrStdout(), " drift:", d.SourceID, d.Fields)
	}
	for _, id := range report.NoIdentifier {
		fmt.Fprintln(cmd.OutOrStdout(), " no identifier:", id)
	}
	if n := len(report.Skipped); n > 0 {
		fmt.Fprintf(cmd.OutOrStdout(), "skipped by the import, not looked for: %d\n", n)
	}
}
