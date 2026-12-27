package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/connector/azureb2c"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/connector/flatfile"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/connector/ldapsource"
	"github.com/cerberauth/iamigrate/pkg/connector/sapcdc"
	"github.com/cerberauth/iamigrate/pkg/connector/scim"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
	"github.com/cerberauth/iamigrate/pkg/lifecycle"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/x/telemetryx"
	"github.com/getargvio/argvio-go"
	"github.com/spf13/cobra"
)

func newExportCmd() *cobra.Command {
	var (
		source   string
		in       string
		format   string
		mapPath  string
		outDir   string
		adminURL string
		noGzip   bool
		fbAuth   firebaseFlags
		fbHash   firebaseHashFlags
		a0Auth   auth0Flags
		a0Export auth0.ExportOptions
		azAuth   azureB2CFlags
		azExport azureb2c.ExportOptions
		kcExport keycloak.ExportOptions

		withOrganizations bool

		ffDirectory flatfileDirectoryFlags
		sqlOpts     sqlFlags
		ldapOpts    ldapFlags
		scimOpts    scimFlags
		cdcOpts     sapCDCFlags
		cdcExport   sapcdc.ExportOptions
	)

	cmd := &cobra.Command{
		Use:   "export",
		Short: "Export identities from a source into CMF",
		RunE: func(cmd *cobra.Command, args []string) error {
			if !appsource.Has(source) && source != flatfile.Name && source != sqlsource.Name && source != kratos.Name && source != keycloak.Name && source != firebase.Name && source != auth0.Name && source != azureb2c.Name && source != ldapsource.Name && source != ldapsource.ActiveDirectoryName && source != scim.Name && source != sapcdc.Name {
				return fmt.Errorf("unsupported --source %q (supports %s, \"flatfile\", \"sql\", \"kratos\", \"keycloak\", \"firebase\", \"auth0\", \"azure-ad-b2c\", \"ldap\", \"activedirectory\", \"scim\", and \"sap-cdc\"; use `iamigrate testdata generate` for the fixture source)", source, quotedNames(appsource.Names()))
			}
			if (source == flatfile.Name || source == keycloak.Name) && in == "" {
				return fmt.Errorf("--in is required for --source %s", source)
			}
			if source != flatfile.Name && ffDirectory.given() {
				return fmt.Errorf("--organizations, --roles and --memberships only apply to --source %s", flatfile.Name)
			}

			isDirectory := source == ldapsource.Name || source == ldapsource.ActiveDirectoryName
			// --url and --groups-as are the directory's and the SCIM
			// provider's alike.
			directoryOnly := ldapOpts
			if source == scim.Name {
				directoryOnly.url, directoryOnly.groupsAs = "", ""
			}
			if !isDirectory && directoryOnly.given() {
				return fmt.Errorf("--url, --base-dn, --bind-dn, --groups-as and the other directory flags only apply to --source %s", ldapsource.Name)
			}
			var ldapExport ldapsource.ExportOptions
			if isDirectory {
				var err error
				if ldapExport, err = ldapOpts.options(azExport.Filter); err != nil {
					return err
				}
			}
			var scimClient *scim.Client
			if source == scim.Name {
				scimOpts.url, scimOpts.token = ldapOpts.url, a0Auth.token
				scimOpts.clientID, scimOpts.clientSecret = a0Auth.clientID, a0Auth.clientSecret
				var err error
				if scimClient, err = scimOpts.client(); err != nil {
					return err
				}
				switch ldapOpts.groupsAs {
				case scim.GroupsAsOrganizations, scim.GroupsAsRoles, scim.GroupsAsNone:
				default:
					return fmt.Errorf("--groups-as is required for --source %s: organizations, roles or none", scim.Name)
				}
			} else if scimOpts.tokenURL != "" || len(scimOpts.scopes) > 0 {
				return fmt.Errorf("--token-url and --scope only apply to --source %s", scim.Name)
			}
			if source != sapcdc.Name && (cdcOpts.given() || cdcExport.CountTFA) {
				return fmt.Errorf("--api-key, --data-center, --user-key, --secret and --count-tfa only apply to --source %s", sapcdc.Name)
			}
			var cdcClient *sapcdc.Client
			if source == sapcdc.Name {
				var err error
				if cdcClient, err = cdcOpts.client(); err != nil {
					return err
				}
				// --query and --limit are shared with other sources.
				cdcExport.Query, sqlOpts.query = sqlOpts.query, ""
			}
			sqlOpts.tablePrefixSet = cmd.Flags().Changed("table-prefix")
			if source != sqlsource.Name && !appsource.Has(source) && sqlOpts.given() {
				return fmt.Errorf("--driver, --dsn, --dsn-file, --table-prefix, --app-secret and the --*query flags only apply to --source %s", strings.Join(append([]string{sqlsource.Name}, appsource.Names()...), ", "))
			}
			var appExport appsource.ExportOptions
			if appsource.Has(source) {
				var err error
				if appExport, err = sqlOpts.appOptions(source); err != nil {
					return err
				}
			}
			var sqlExport sqlsource.ExportOptions
			if source == sqlsource.Name {
				var err error
				if sqlExport, err = sqlOpts.options(); err != nil {
					return err
				}
			}

			var fileMapping mapping.Mapping
			if mapPath != "" {
				if !slices.Contains(mappingSources, source) {
					return fmt.Errorf("--mapping only applies to --source %s", strings.Join(mappingSources, ", "))
				}
				var err error
				if fileMapping, err = mapping.Load(mapPath); err != nil {
					return err
				}
			}
			pass, err := exportPass(cmd.Context(), fileMapping)
			if err != nil {
				return err
			}

			// Everything a Firebase export needs is checked before the output
			// file is created, so a mistake doesn't leave an empty export.
			var fbClient *firebase.Client
			var fbScrypt *iamhash.FirebaseScryptConfig
			if source == firebase.Name {
				var err error
				if fbClient, err = fbAuth.client(); err != nil {
					return err
				}
				if fbScrypt, err = fbHash.config(); err != nil {
					return err
				}
				if fbScrypt == nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "iamigrate: no --hash-signer-key given: password hashes are exported as non-portable, so users will have to reset their passwords")
				}
			}

			// Likewise for Auth0: credentials and the field selection are
			// checked before anything is written.
			var a0Client *auth0.Client
			if source == auth0.Name {
				var err error
				if a0Client, err = a0Auth.client(); err != nil {
					return err
				}
				if err := auth0.ValidateExportFields(a0Export.Fields); err != nil {
					return err
				}
				fmt.Fprintln(cmd.ErrOrStderr(), "iamigrate: Auth0 doesn't return password hashes through its API: users are exported without a password, so they will have to reset it (see the Auth0 export guide to get the hashes from Auth0 support)")
			}

			if withOrganizations && !slices.Contains(organizationSources, source) {
				return fmt.Errorf("--with-organizations only applies to --source %s", strings.Join(organizationSources, ", "))
			}
			a0Export.Organizations, kcExport.Organizations = withOrganizations, withOrganizations
			if source != keycloak.Name && (kcExport.GroupsAsOrganizations || kcExport.ClientRoles) {
				return fmt.Errorf("--groups-as-organizations and --client-roles only apply to --source %s", keycloak.Name)
			}
			if (kcExport.GroupsAsOrganizations || kcExport.ClientRoles) && !withOrganizations {
				return fmt.Errorf("--groups-as-organizations and --client-roles need --with-organizations")
			}

			// And for Azure AD B2C.
			var azClient *azureb2c.Client
			if source == azureb2c.Name {
				var err error
				if azClient, err = azAuth.withCredentials(fbAuth.accessToken, a0Auth.clientID, a0Auth.clientSecret).client(); err != nil {
					return err
				}
				if err := azureb2c.ValidateExtensionAttributes(azExport.ExtensionAttributes); err != nil {
					return err
				}
				azExport.Limit = a0Export.Limit
				fmt.Fprintln(cmd.ErrOrStderr(), "iamigrate: Azure AD B2C doesn't return password hashes through Microsoft Graph: users are exported without a password, so they will have to reset it")
			}

			if err := storage.MkdirAll(cmd.Context(), outDir); err != nil {
				return err
			}

			// The users file becomes visible only once the export is
			// complete and approved, so a failed or vetoed run leaves none.
			usersPath, newWriter := usersOutput(outDir, noGzip)
			users, err := storage.CreateAs(cmd.Context(), usersPath, storage.RoleUsers)
			if err != nil {
				return err
			}
			defer users.Close()
			usersSum := storage.WithSHA256(users)
			// With export strategies, the export is written aside, in a
			// local temporary file, and rewritten through them into the
			// users file.
			var dst io.Writer = usersSum
			var rawPath string
			var raw *os.File
			if pass != nil {
				if raw, err = os.CreateTemp("", "iamigrate-export-*.raw"); err != nil {
					return err
				}
				rawPath = raw.Name()
				defer os.Remove(rawPath)
				defer raw.Close()
				dst = raw
			}

			w := newWriter(dst)
			// The metadata keys are collected as the final users file is written:
			// it may be encrypted, and is not read back.
			keys := newMetadataKeys()
			if pass == nil {
				w.Observe(keys.add)
			}
			var manifest connector.Manifest
			ctx, bar := startProgress(cmd)
			defer bar.Done()
			exportStart := time.Now()
			var src connector.SourceConnector
			var opts connector.ExportOptions
			switch source {
			case kratos.Name:
				if adminURL == "" {
					adminURL = os.Getenv("KRATOS_ADMIN_URL")
				}
				if adminURL == "" {
					return fmt.Errorf("--admin-url (or $KRATOS_ADMIN_URL) is required for --source kratos")
				}
				src, opts = kratos.New(kratos.NewClient(adminURL), ""), kratos.ExportOptions{}
			case keycloak.Name:
				kcExport.Path = in
				src, opts = keycloak.New(nil), kcExport
			case firebase.Name:
				src, opts = firebase.New(fbClient), firebase.ExportOptions{Scrypt: fbScrypt, Organizations: withOrganizations}
			case auth0.Name:
				src, opts = auth0.New(a0Client), a0Export
			case azureb2c.Name:
				azExport.Mapping = fileMapping
				src, opts = azureb2c.New(azClient), azExport
			case ldapsource.Name:
				ldapExport.Mapping = fileMapping
				src, opts = ldapsource.New(), ldapExport
			case ldapsource.ActiveDirectoryName:
				ldapExport.Mapping = fileMapping
				src, opts = ldapsource.NewActiveDirectory(), ldapExport
			case scim.Name:
				src, opts = scim.New(scimClient), scim.ExportOptions{GroupsAs: ldapOpts.groupsAs}
			case sapcdc.Name:
				cdcExport.Limit = a0Export.Limit
				src, opts = sapcdc.New(cdcClient), cdcExport
			case sqlsource.Name:
				sqlExport.Mapping = fileMapping
				src, opts = sqlsource.New(), sqlExport
			case flatfile.Name:
				src, opts = flatfile.New(), flatfile.ExportOptions{
					Path: in, Format: flatfile.Format(format), Mapping: fileMapping,
					Organizations: ffDirectory.organizations.file(format),
					Roles:         ffDirectory.roles.file(format),
					Memberships:   ffDirectory.memberships.file(format),
				}
			default:
				appExport.Mapping = fileMapping
				app, err := appsource.New(source)
				if err != nil {
					return err
				}
				src, opts = app, appExport
			}
			bar.Stage("exporting users", 0)
			manifest, err = src.Export(ctx, w, opts)
			bar.Done()
			if err != nil {
				return err
			}
			recordExport(ctx, source, time.Since(exportStart), manifest)
			if err := w.Close(); err != nil {
				return err
			}
			if pass != nil {
				if err := raw.Close(); err != nil {
					return err
				}
				if err := rewriteExport(ctx, pass, rawPath, usersSum, newWriter, &manifest, keys.add); err != nil {
					return err
				}
			}
			// A vetoed export is not to be used: it is never committed.
			if err := lifecycle.ExportAfter(ctx, manifest); err != nil {
				return err
			}
			if err := users.Commit(); err != nil {
				return err
			}
			manifest.Files = map[string]string{storage.Base(usersPath): usersSum.SHA256()}
			dirSums, err := connector.WriteDirectory(ctx, outDir, src)
			if err != nil {
				return err
			}
			for name, sum := range dirSums {
				manifest.Files[name] = sum
			}
			if err := connector.WriteManifest(ctx, outDir, manifest); err != nil {
				return err
			}

			// Recognized columns need no manual edits; any custom column
			// that landed in app_metadata is flagged as a manual step.
			appKeys, userKeys := keys.sorted()
			m := mapping.Scaffold("", "", appKeys, userKeys)
			if source == sapcdc.Name {
				// data, preferences and custom profile attributes are all the
				// site's own: each is to be checked.
				for _, k := range userKeys {
					m.ManualSteps = append(m.ManualSteps, mapping.ManualStep{
						Field:  "user_metadata." + k,
						Reason: fmt.Sprintf("confirm the custom profile attribute %s should be kept", k),
					})
				}
			}
			// Keep how the file's columns were read next to the export, and
			// don't lose it when --mapping is the file written here.
			m.RecordsPath, m.Fields, m.Identities = fileMapping.RecordsPath, fileMapping.Fields, fileMapping.Identities
			m.Organizations, m.Roles, m.Memberships = fileMapping.Organizations, fileMapping.Roles, fileMapping.Memberships
			if err := mapping.Save(storage.Join(outDir, "mapping.yaml"), m); err != nil {
				return err
			}

			if n := len(manifest.DroppedIdentifiers); n > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "iamigrate: %d sign-in identities were left out: see dropped_identifiers in the manifest\n", n)
			}
			if n := len(manifest.RequiresPasswordReset); n > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(), "iamigrate: %d users are exported without a password the target can be given: they will have to reset it\n", n)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "exported %d users -> %s (%d skipped)\n",
				manifest.RecordCount, usersPath, len(manifest.SkippedRecords))
			return nil
		},
	}

	cmd.Flags().StringVar(&source, "source", "", "source connector name: flatfile|sql|kratos|keycloak|firebase|auth0|azure-ad-b2c|ldap|activedirectory|scim|sap-cdc|"+strings.Join(appsource.Names(), "|"))
	_ = cmd.MarkFlagRequired("source")
	cmd.Flags().StringVar(&in, "in", "", "input file path (flatfile source), or a kc.sh export realm file or directory (keycloak source)")
	cmd.Flags().StringVar(&format, "format", "csv", "input format: csv|json (flatfile source)")
	cmd.Flags().StringVar(&mapPath, "mapping", "", "mapping.yaml path renaming the file's, query's or directory's own columns into CMF fields, its export strategies (export.user, ids.target) and custom sign-in types (flatfile, sql, azure-ad-b2c, ldap, activedirectory and application sources)")
	ffDirectory.register(cmd)
	sqlOpts.register(cmd)
	ldapOpts.register(cmd)
	cmd.Flags().StringVar(&scimOpts.tokenURL, "token-url", "", "OAuth token endpoint, with --client-id and --client-secret (scim source, or $SCIM_TOKEN_URL)")
	cmd.Flags().StringSliceVar(&scimOpts.scopes, "scope", nil, "OAuth scopes to ask for, comma-separated (scim source)")
	cdcOpts.register(cmd)
	cmd.Flags().BoolVar(&cdcExport.CountTFA, "count-tfa", false, "count each account's second factors as non-portable, one extra call per account (sap-cdc source)")
	cmd.Flags().StringVar(&outDir, "out", "./export/", "output directory")
	cmd.Flags().StringVar(&adminURL, "admin-url", "", "Kratos Admin API base URL (or $KRATOS_ADMIN_URL, kratos source)")
	fbAuth.register(cmd)
	fbHash.register(cmd)
	a0Auth.register(cmd)
	azAuth.register(cmd)
	cmd.Flags().StringSliceVar(&azExport.ExtensionAttributes, "extension-attributes", nil, "B2C custom attributes to export into user_metadata, by Graph name, comma-separated: extension_<app ID>_<name> (azure-ad-b2c source)")
	cmd.Flags().StringVar(&azExport.Filter, "filter", "", "filter limiting the exported users: OData $filter, e.g. \"creationType eq 'LocalAccount'\" (azure-ad-b2c source), or the LDAP filter selecting the users (ldap source; default (objectClass=inetOrgPerson))")
	cmd.Flags().StringVar(&a0Export.ConnectionID, "connection-id", "", "export only the users of this connection, e.g. con_xxx (default: every connection; auth0 source)")
	cmd.Flags().StringSliceVar(&a0Export.Fields, "fields", nil, "export only these user attributes, comma-separated; user_id is always exported (default: all of "+strings.Join(auth0.ExportFields, ",")+"; auth0 source)")
	cmd.Flags().BoolVar(&withOrganizations, "with-organizations", false, "also export organizations, roles and memberships, to organizations.cmf.jsonl, roles.cmf.jsonl and the users; Identity Platform tenants are the organizations of firebase (auth0, keycloak and firebase sources)")
	cmd.Flags().BoolVar(&kcExport.GroupsAsOrganizations, "groups-as-organizations", false, "take the organizations from the realm's top-level groups instead of its organizations (keycloak source, with --with-organizations)")
	cmd.Flags().BoolVar(&kcExport.ClientRoles, "client-roles", false, "also export the roles of the realm's own clients (keycloak source, with --with-organizations)")
	cmd.Flags().IntVar(&a0Export.Limit, "limit", 0, "export at most this many users, to try an export on a sample (default: no limit; auth0, azure-ad-b2c and sap-cdc sources)")
	addHooksFlag(cmd)
	addCryptoFlags(cmd)
	cmd.Flags().BoolVar(&noGzip, "no-gzip", false, "write users.cmf.jsonl uncompressed instead of users.cmf.jsonl.gz")
	return cmd
}

// metadataKeys collects the distinct app_metadata/user_metadata keys of the
// users an export writes, so `export` can flag them as manual mapping steps
// instead of silently passing them through.
type metadataKeys struct{ app, user map[string]bool }

func newMetadataKeys() *metadataKeys {
	return &metadataKeys{app: map[string]bool{}, user: map[string]bool{}}
}

func (m *metadataKeys) add(u cmf.User) {
	for k := range u.AppMetadata {
		m.app[k] = true
	}
	for k := range u.UserMetadata {
		m.user[k] = true
	}
}

func (m *metadataKeys) sorted() (app, user []string) {
	return sortedKeys(m.app), sortedKeys(m.user)
}

// quotedNames lists names as "a", "b", for an error message.
func quotedNames(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = strconv.Quote(n)
	}
	return strings.Join(quoted, ", ")
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Export metrics, declared in the Argvio catalog. Hash algorithms are the
// CMF's own identifiers; anything else is "other".
var (
	exportDuration      = argvio.NewDuration("export.run", argvio.Dims("source"))
	exportUsers         = argvio.NewValue("export.users", argvio.WithUnit(argvio.UnitCount), argvio.Dims("source"))
	exportSkipped       = argvio.NewValue("export.skipped", argvio.WithUnit(argvio.UnitCount), argvio.Dims("source"))
	exportHashAlgorithm = argvio.NewCounter("export.hash-algorithm", argvio.Dims("source", "algorithm"))

	// mappingSources are the sources --mapping applies to.
	mappingSources = append([]string{flatfile.Name, sqlsource.Name, azureb2c.Name, ldapsource.Name, ldapsource.ActiveDirectoryName}, appsource.Names()...)
	// organizationSources are the sources --with-organizations applies to.
	organizationSources = []string{auth0.Name, keycloak.Name, firebase.Name}

	exportSources  = append([]string{flatfile.Name, sqlsource.Name, kratos.Name, keycloak.Name, firebase.Name, auth0.Name, azureb2c.Name, ldapsource.Name, ldapsource.ActiveDirectoryName, scim.Name, sapcdc.Name}, appsource.Names()...)
	hashAlgorithms = []string{
		string(cmf.AlgBcrypt), string(cmf.AlgScrypt), string(cmf.AlgPBKDF2), string(cmf.AlgArgon2),
		string(cmf.AlgMD5), string(cmf.AlgSHA1), string(cmf.AlgSHA256), string(cmf.AlgSHA512),
		string(cmf.AlgMD4), string(cmf.AlgHMAC), string(cmf.AlgLDAP),
	}
)

func recordExport(ctx context.Context, source string, d time.Duration, m connector.Manifest) {
	source = telemetryx.Vocab(source, exportSources...)
	exportDuration.Record(ctx, d, source)
	exportUsers.Record(ctx, float64(m.RecordCount), source)
	exportSkipped.Record(ctx, float64(len(m.SkippedRecords)), source)
	for alg, n := range m.HashAlgorithmCounts {
		exportHashAlgorithm.Add(ctx, int64(n), source, telemetryx.Vocab(string(alg), hashAlgorithms...))
	}
}

// flatfileDirectoryFlags names the flat-file source's files of
// organizations, roles and memberships.
type flatfileDirectoryFlags struct {
	organizations, roles, memberships flatfileInput
}

func (f *flatfileDirectoryFlags) register(cmd *cobra.Command) {
	cmd.Flags().StringVar((*string)(&f.organizations), "organizations", "", "organizations file, mapped by the organizations section of --mapping; written to organizations.cmf.jsonl (flatfile source)")
	cmd.Flags().StringVar((*string)(&f.roles), "roles", "", "roles file, mapped by the roles section of --mapping; written to roles.cmf.jsonl (flatfile source)")
	cmd.Flags().StringVar((*string)(&f.memberships), "memberships", "", "memberships file (user_id, organization, role), mapped by the memberships section of --mapping and joined into the users (flatfile source)")
}

func (f flatfileDirectoryFlags) given() bool {
	return f.organizations != "" || f.roles != "" || f.memberships != ""
}

// flatfileInput is the path of a flat file whose format is told by its
// .csv or .json extension, else is the users file's.
type flatfileInput string

func (p flatfileInput) file(format string) flatfile.File {
	switch strings.ToLower(filepath.Ext(string(p))) {
	case ".csv":
		format = string(flatfile.FormatCSV)
	case ".json":
		format = string(flatfile.FormatJSON)
	}
	return flatfile.File{Path: string(p), Format: flatfile.Format(format)}
}
