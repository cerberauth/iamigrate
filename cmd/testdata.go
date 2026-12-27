package cmd

import (
	"context"
	"fmt"
	"io"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/fixture"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/spf13/cobra"
)

func newTestdataCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "testdata", Short: "Synthetic CMF test data"}
	cmd.AddCommand(newTestdataGenerateCmd())
	return cmd
}

func newTestdataGenerateCmd() *cobra.Command {
	var (
		count       int
		hashSpecs   []string
		mfaSpecs    []string
		idSpecs     []string
		linkedSpecs []string
		locale      string
		seed        int64
		outDir      string
		noAnswerKey bool
		noGzip      bool
	)

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate a synthetic CMF fixture and answer-key.json",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(hashSpecs) == 0 {
				return fmt.Errorf("at least one --hash <algo>:<params> is required")
			}
			var hashes []fixture.HashSpec
			for _, s := range hashSpecs {
				spec, err := fixture.ParseHashSpec(s)
				if err != nil {
					return err
				}
				hashes = append(hashes, spec)
			}
			var mfas []fixture.MFASpec
			for _, s := range mfaSpecs {
				spec, err := fixture.ParseMFASpec(s)
				if err != nil {
					return err
				}
				mfas = append(mfas, spec)
			}
			var linked []fixture.LinkedSpec
			for _, s := range linkedSpecs {
				spec, err := fixture.ParseLinkedSpec(s)
				if err != nil {
					return err
				}
				linked = append(linked, spec)
			}
			var identifiers []fixture.IdentifierSpec
			for _, s := range idSpecs {
				spec, err := fixture.ParseIdentifierSpec(s)
				if err != nil {
					return err
				}
				identifiers = append(identifiers, spec)
			}

			if err := storage.MkdirAll(cmd.Context(), outDir); err != nil {
				return err
			}

			answerKeyPath := ""
			if !noAnswerKey {
				answerKeyPath = storage.Join(outDir, "answer-key.json")
			}

			opts := fixture.ExportOptions{
				Count:         count,
				Hashes:        hashes,
				MFAs:          mfas,
				Linked:        linked,
				Identifiers:   identifiers,
				Locale:        locale,
				Seed:          seed,
				AnswerKeyPath: answerKeyPath,
			}

			usersPath, newWriter := usersOutput(outDir, noGzip)
			f, err := storage.CreateAs(cmd.Context(), usersPath, storage.RoleUsers)
			if err != nil {
				return err
			}
			defer f.Close()
			sum := storage.WithSHA256(f)

			w := newWriter(sum)
			ctx, bar := startProgress(cmd)
			defer bar.Done()
			bar.Stage("generating users", count)
			manifest, err := fixture.New().Export(ctx, w, opts)
			bar.Done()
			if err != nil {
				return err
			}
			if err := w.Close(); err != nil {
				return err
			}
			if err := f.Commit(); err != nil {
				return err
			}

			manifest.Files = map[string]string{storage.Base(usersPath): sum.SHA256()}
			if err := connector.WriteManifest(ctx, outDir, manifest); err != nil {
				return err
			}
			if storage.IsLocal(outDir) {
				if err := writeGitignore(ctx, outDir); err != nil {
					return err
				}
			}

			fmt.Fprintf(cmd.OutOrStdout(), "generated %d users -> %s\n", manifest.RecordCount, storage.Redact(usersPath))
			if answerKeyPath != "" {
				note := ""
				if storage.IsLocal(outDir) {
					note = " (gitignored)"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "answer key -> %s%s\n", storage.Redact(answerKeyPath), note)
			}
			return nil
		},
	}

	cmd.Flags().IntVar(&count, "count", 100, "number of synthetic users to generate")
	cmd.Flags().StringArrayVar(&hashSpecs, "hash", nil, "repeatable: <algo>:<params>, e.g. bcrypt:cost=10")
	cmd.Flags().StringArrayVar(&mfaSpecs, "mfa", nil, "repeatable: <type>:rate=<0-1>, e.g. totp:rate=0.3")
	cmd.Flags().StringArrayVar(&linkedSpecs, "linked", nil, "repeatable: <kind>:rate=<0-1> with kind local|federated, to give users linked identities, e.g. local:rate=0.2")
	cmd.Flags().StringArrayVar(&idSpecs, "identifier", nil, "repeatable: login identifiers per user, <kind>[+<kind>...] with kind email|username|phone, e.g. username or email+phone; spread round-robin (default email)")
	cmd.Flags().StringVar(&locale, "locale", "en", "locale passed to the fake-data generator")
	cmd.Flags().Int64Var(&seed, "seed", 1, "seed for deterministic output")
	cmd.Flags().StringVar(&outDir, "out", "./fixtures/", "output directory")
	cmd.Flags().BoolVar(&noAnswerKey, "no-answer-key", false, "skip writing answer-key.json")
	cmd.Flags().BoolVar(&noGzip, "no-gzip", false, "write users.cmf.jsonl uncompressed instead of users.cmf.jsonl.gz")

	addEncryptFlags(cmd)
	return cmd
}

// usersOutput returns the users file path inside outDir and the matching
// CMF writer constructor: gzip-compressed by default, plain JSONL with
// noGzip. Importers detect either format.
func usersOutput(outDir string, noGzip bool) (string, func(io.Writer) *cmf.Writer) {
	if noGzip {
		return storage.Join(outDir, "users.cmf.jsonl"), cmf.NewPlainWriter
	}
	return storage.Join(outDir, "users.cmf.jsonl.gz"), cmf.NewWriter
}

// writeGitignore ensures answer-key.json is gitignored in the output
// directory.
func writeGitignore(ctx context.Context, outDir string) error {
	path := storage.Join(outDir, ".gitignore")
	if exists, err := storage.Exists(ctx, path); err != nil {
		return err
	} else if exists {
		return nil // don't clobber an existing one
	}
	return storage.WriteFile(ctx, path, []byte("answer-key.json\n"))
}
