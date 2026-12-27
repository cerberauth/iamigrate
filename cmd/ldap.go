package cmd

import (
	"context"
	"os"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource"
	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/spf13/cobra"
)

// envLDAPPassword is where the ldap source's bind password is read from when
// no flag gives it, as job params never hold it.
const envLDAPPassword = "LDAP_BIND_PASSWORD"

// ldapFlags configures the ldap source.
type ldapFlags struct {
	url, baseDN, bindDN, bindPassword, caFile string
	groupsAs, groupBaseDN, groupFilter        string
	startTLS, insecure                        bool
}

func (f *ldapFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.url, "url", "", "directory URL, ldaps://host[:port] or ldap://host[:port] with --starttls (ldap and activedirectory sources), or SCIM base URL (scim source)")
	cmd.Flags().StringVar(&f.baseDN, "base-dn", "", "DN users are searched under (ldap and activedirectory sources)")
	cmd.Flags().StringVar(&f.bindDN, "bind-dn", "", "DN to bind as; it needs to read userPassword to export hashes (ldap and activedirectory sources; default: anonymous)")
	cmd.Flags().StringVar(&f.bindPassword, "bind-password", "", "password of --bind-dn, or a secret reference to it (or $"+envLDAPPassword+"; ldap and activedirectory sources)")
	cmd.Flags().BoolVar(&f.startTLS, "starttls", false, "upgrade an ldap:// connection to TLS (ldap and activedirectory sources)")
	cmd.Flags().BoolVar(&f.insecure, "insecure", false, "allow an ldap:// connection without TLS: passwords and hashes travel in clear (ldap and activedirectory sources)")
	cmd.Flags().StringVar(&f.caFile, "ca-file", "", "PEM certificate authorities to check the server with, instead of the system's (ldap and activedirectory sources)")
	cmd.Flags().StringVar(&f.groupsAs, "groups-as", "", "what the directory's groups become: "+strings.Join([]string{ldapsource.GroupsAsOrganizations, ldapsource.GroupsAsRoles, ldapsource.GroupsAsNone}, "|")+" (required; ldap, activedirectory and scim sources)")
	cmd.Flags().StringVar(&f.groupBaseDN, "group-base-dn", "", "DN groups are searched under (ldap and activedirectory sources; default: --base-dn)")
	cmd.Flags().StringVar(&f.groupFilter, "group-filter", "", "LDAP filter selecting the groups (ldap and activedirectory sources; default: "+ldapsource.DefaultGroupFilter+")")
}

// given reports whether any ldap source flag is set.
func (f ldapFlags) given() bool { return f != ldapFlags{} }

// options checks the flags and returns the export options they describe, the
// password resolved. filter is --filter, shared with other sources.
func (f ldapFlags) options(filter string) (ldapsource.ExportOptions, error) {
	password := f.bindPassword
	if password == "" {
		password = os.Getenv(envLDAPPassword)
	}
	password, err := secret.ResolveLenient(context.Background(), password)
	if err != nil {
		return ldapsource.ExportOptions{}, err
	}
	opts := ldapsource.ExportOptions{
		URL: f.url, StartTLS: f.startTLS, Insecure: f.insecure, CAFile: f.caFile,
		BindDN: f.bindDN, Password: password, BaseDN: f.baseDN, Filter: filter,
		GroupsAs: f.groupsAs, GroupBaseDN: f.groupBaseDN, GroupFilter: f.groupFilter,
	}
	return opts, opts.Check()
}
