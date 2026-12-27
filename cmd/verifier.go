package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/iamigrate/pkg/verifier"
	"github.com/cerberauth/x/fsx"
	"github.com/spf13/cobra"
)

// verifiersFile is the verifier table an import writes next to its users.
const verifiersFile = "verifiers.jsonl"

// envVerifierToken is the token login hooks authenticate with.
const envVerifierToken = "IAMIGRATE_VERIFIER_TOKEN"

// minTokenLength keeps the token, which guards a password check, unguessable.
const minTokenLength = 16

// writeVerifiers writes the verifier table of an import of the users at in,
// when its lazy strategies left one, to the --verifiers path or next to in.
func writeVerifiers(cmd *cobra.Command, report connector.ImportReport, in string) error {
	if len(report.Verifiers) == 0 {
		return nil
	}
	path, _ := cmd.Flags().GetString("verifiers")
	if path == "" {
		path = storage.Join(storage.Dir(in), verifiersFile)
	}
	f, err := storage.CreateAs(cmd.Context(), path, storage.RoleVerifiers)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := verifier.Write(f, report.Verifiers); err != nil {
		return err
	}
	if err := f.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(cmd.OutOrStdout(), "%d account(s) to verify at sign-in -> %s (password hashes: keep it secret, run `iamigrate verifier serve`)\n",
		len(report.Verifiers), storage.Redact(path))
	return nil
}

func newVerifierCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "verifier",
		Short: "Check, at sign-in, the passwords an import couldn't carry (the lazy strategies)",
	}
	addIdentityFlag(cmd)
	cmd.AddCommand(newVerifierServeCmd(), newVerifierPendingCmd())
	return cmd
}

func readTable(ctx context.Context, path string) (*verifier.Table, error) {
	f, err := storage.Open(ctx, path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return verifier.Read(f)
}

// migration is one line of the file of the accounts that signed in.
type migration struct {
	SourceID   string    `json:"source_id"`
	Identifier string    `json:"identifier"`
	At         time.Time `json:"at"`
}

// recorder appends each sign-in to path.
func recorder(path string) (func(connector.VerifierEntry, string) error, func() error, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // operator-given path
	if err != nil {
		return nil, nil, err
	}
	var mu sync.Mutex
	enc := json.NewEncoder(f)
	return func(e connector.VerifierEntry, identifier string) error {
		mu.Lock()
		defer mu.Unlock()
		return enc.Encode(migration{SourceID: e.SourceID, Identifier: identifier, At: time.Now().UTC()})
	}, f.Close, nil
}

func verifierToken(ctx context.Context, file string) (string, error) {
	token := os.Getenv(envVerifierToken)
	if file != "" {
		b, err := fsx.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("--token-file: %w", err)
		}
		token = string(b)
	}
	token, err := secret.ResolveLenient(ctx, token)
	if err != nil {
		return "", err
	}
	if token = strings.TrimSpace(token); len(token) < minTokenLength {
		return "", fmt.Errorf("a token of at least %d characters is required: --token-file or $%s", minTokenLength, envVerifierToken)
	}
	return token, nil
}

func newVerifierServeCmd() *cobra.Command {
	var table, migrated, listen, tokenFile string
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Answer the target's login hook from a verifier table",
		Long: "Answer the target's login hook from the verifier table an import wrote: POST /kratos (password migration web hook), " +
			"POST /auth0 (custom database login script) and POST /cognito (user migration Lambda). Requests carry the token " +
			"as \"Authorization: Bearer <token>\". It serves plain HTTP: put it behind TLS.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			token, err := verifierToken(cmd.Context(), tokenFile)
			if err != nil {
				return err
			}
			t, err := readTable(cmd.Context(), table)
			if err != nil {
				return err
			}
			record, closeRecord, err := recorder(migrated)
			if err != nil {
				return err
			}
			defer func() { _ = closeRecord() }()
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			srv := &http.Server{Handler: verifier.Handler(t, token, record), ReadHeaderTimeout: 10 * time.Second}
			fmt.Fprintf(cmd.OutOrStdout(), "verifying %d account(s) on %s\n", len(t.Entries()), ln.Addr())
			served := make(chan error, 1)
			go func() { served <- srv.Serve(ln) }()
			select {
			case err := <-served:
				return err
			case <-ctx.Done():
			}
			shut, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if err := srv.Shutdown(shut); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&table, "table", "", "verifiers.jsonl an import wrote")
	cmd.Flags().StringVar(&migrated, "migrated", "migrated.jsonl", "file each successful sign-in is appended to")
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8090", "address to listen on")
	cmd.Flags().StringVar(&tokenFile, "token-file", "", "file holding the token login hooks send (or $"+envVerifierToken+", or a secret reference)")
	_ = cmd.MarkFlagRequired("table")
	return cmd
}

func newVerifierPendingCmd() *cobra.Command {
	var table, migrated string
	cmd := &cobra.Command{
		Use:   "pending",
		Short: "List the accounts that haven't signed in yet, before retiring the verifier",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			t, err := readTable(cmd.Context(), table)
			if err != nil {
				return err
			}
			done := map[string]bool{}
			f, err := os.Open(migrated) //nolint:gosec // operator-given path
			if err != nil {
				return err
			}
			defer f.Close()
			for dec := json.NewDecoder(f); ; {
				var m migration
				if err := dec.Decode(&m); errors.Is(err, io.EOF) {
					break
				} else if err != nil {
					return fmt.Errorf("--migrated: %w", err)
				}
				done[m.SourceID] = true
			}
			n := 0
			for _, e := range t.Entries() {
				if done[e.SourceID] {
					continue
				}
				n++
				identifier := ""
				if len(e.Identifiers) > 0 {
					identifier = e.Identifiers[0]
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", e.SourceID, identifier)
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "%d of %d account(s) haven't signed in\n", n, len(t.Entries()))
			return nil
		},
	}
	cmd.Flags().StringVar(&table, "table", "", "verifiers.jsonl an import wrote")
	cmd.Flags().StringVar(&migrated, "migrated", "migrated.jsonl", "file `verifier serve` appends sign-ins to")
	_ = cmd.MarkFlagRequired("table")
	return cmd
}
