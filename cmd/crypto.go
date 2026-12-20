package cmd

import (
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/spf13/cobra"
)

// chainPreRun adds fn to the PersistentPreRunE of cmd, after whatever it
// already runs.
func chainPreRun(cmd *cobra.Command, fn func(c *cobra.Command, args []string) error) {
	prev := cmd.PersistentPreRunE
	cmd.PersistentPreRunE = func(c *cobra.Command, args []string) error {
		if prev != nil {
			if err := prev(c, args); err != nil {
				return err
			}
		}
		return fn(c, args)
	}
}

// addEncryptFlags gives cmd, and its subcommands, the flags of a command that
// writes CMF files, passwords, an answer key or reports: --encrypt and
// --allow-plaintext. It puts the recipients in the command's context, for
// storage.CreateAs.
func addEncryptFlags(cmd *cobra.Command) {
	var encrypt []string
	var allowPlaintext bool
	cmd.PersistentFlags().StringArrayVar(&encrypt, "encrypt", nil,
		"encrypt every CMF file, password file, answer key and report written to this recipient, repeatable: age:<recipient> (an age1... or age1pq1... key, or an SSH public key); the files are read back with --identity")
	cmd.PersistentFlags().BoolVar(&allowPlaintext, "allow-plaintext", false,
		"allow writing the cleartext passwords or answer key to a remote URI without --encrypt")
	chainPreRun(cmd, func(c *cobra.Command, _ []string) error {
		recipients, err := storage.ParseRecipients(encrypt)
		if err != nil {
			return err
		}
		cr := storage.CryptoFrom(c.Context())
		cr.Recipients, cr.AllowPlaintext = recipients, allowPlaintext
		c.SetContext(storage.WithCrypto(c.Context(), cr))
		return nil
	})
}

// addIdentityFlag gives cmd, and its subcommands, --identity, the age
// identity file that decrypts the files they read. Whether a file is
// encrypted is told by its header.
func addIdentityFlag(cmd *cobra.Command) {
	var identity []string
	cmd.PersistentFlags().StringArrayVar(&identity, "identity", nil,
		"age identity file (AGE-SECRET-KEY-1... lines, or an SSH private key), or a secret reference to its content, decrypting the encrypted files read, repeatable")
	chainPreRun(cmd, func(c *cobra.Command, _ []string) error {
		ids, err := storage.LoadIdentities(identity)
		if err != nil {
			return err
		}
		cr := storage.CryptoFrom(c.Context())
		cr.Identities = ids
		c.SetContext(storage.WithCrypto(c.Context(), cr))
		return nil
	})
}

// addCryptoFlags gives cmd both --encrypt (with --allow-plaintext) and
// --identity: a command that reads and writes files.
func addCryptoFlags(cmd *cobra.Command) {
	addEncryptFlags(cmd)
	addIdentityFlag(cmd)
}
