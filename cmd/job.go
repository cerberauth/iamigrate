package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/cerberauth/iamigrate/internal/api"
	"github.com/cerberauth/iamigrate/internal/jobs"
	_ "github.com/cerberauth/iamigrate/internal/jobs/azblobstore" // azblob:// job stores
	_ "github.com/cerberauth/iamigrate/internal/jobs/gcsstore"    // gs:// job stores
	_ "github.com/cerberauth/iamigrate/internal/jobs/s3store"     // s3:// job stores
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/progress"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/x/telemetryx"
	"github.com/getargvio/argvio-go"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Environment variables the job commands read when --api-url is used, and
// `serve` reads for the token it requires.
const (
	envAPIURL   = "IAMIGRATE_API_URL"
	envAPIToken = "IAMIGRATE_API_TOKEN"
)

// pollInterval is how often `job run --api-url` asks the server how the job
// is doing.
const pollInterval = time.Second

// jobFlags say which jobs the job commands act on: the jobs kept in store and run in process, or
// those of the `iamigrate serve` instance at apiURL.
type jobFlags struct {
	store, apiURL, hooks string
}

// client returns the client of the server --api-url names, or nil if the
// jobs are the local ones.
func (f *jobFlags) client() *api.Client {
	if f.apiURL == "" {
		return nil
	}
	return &api.Client{BaseURL: f.apiURL, Token: os.Getenv(envAPIToken)}
}

func (f *jobFlags) runner() (*jobs.Runner, error) {
	r, err := openJobRunner(f.store)
	if err != nil {
		return nil, err
	}
	if r.Hooks, err = loadHooks(f.hooks); err != nil {
		return nil, err
	}
	return r, nil
}

func newJobCmd() *cobra.Command {
	var f jobFlags

	cmd := &cobra.Command{
		Use:   "job",
		Short: "Run export, validate, import, and verify as one resumable job",
	}
	addStoreFlag(cmd.PersistentFlags(), &f.store)
	cmd.PersistentFlags().StringVar(&f.apiURL, "api-url", os.Getenv(envAPIURL),
		"drive the jobs of a running `iamigrate serve` at this URL instead of running them in process (or $"+envAPIURL+"; its bearer token is $"+envAPIToken+")")
	cmd.PersistentFlags().StringVar(&f.hooks, "hooks", "",
		"hooks.yaml path: the hooks the jobs run in this process fire (see `iamigrate serve --hooks` for a server's)")
	cmd.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if f.apiURL != "" && f.hooks != "" {
			return fmt.Errorf("--hooks can't be used with --api-url: a server's jobs fire the hooks it was started with (serve --hooks)")
		}
		return nil
	}
	addIdentityFlag(cmd)
	cmd.AddCommand(newJobCreateCmd(&f), newJobRunCmd(&f), newJobRetryCmd(&f), newJobDeliverCmd(&f), newJobStatusCmd(&f), newJobReportCmd(&f))
	return cmd
}

// storeHelp describes --store.
const storeHelp = "where the jobs' state is kept: a local directory, or a URI of a remote store, shared by several processes"

// addStoreFlag adds --store, and --dir, its deprecated former name.
func addStoreFlag(flags *pflag.FlagSet, store *string) {
	flags.StringVar(store, "store", "./jobs/", storeHelp)
	flags.StringVar(store, "dir", "./jobs/", storeHelp)
	_ = flags.MarkDeprecated("dir", "use --store")
}

func openJobRunner(location string) (*jobs.Runner, error) {
	store, err := jobs.OpenStore(context.Background(), location)
	if err != nil {
		return nil, err
	}
	return &jobs.Runner{Store: store, Steps: jobs.NewSteps(jobConnectors())}, nil
}

// checkJobParams checks everything about a new job that can be checked
// without running a step, so a mistake surfaces now instead of after a long
// export.
func checkJobParams(params map[string]string) error {
	if p := params[jobs.ParamPublish]; p != "" {
		if err := storage.Validate(p); err != nil {
			return fmt.Errorf("publish: %w", err)
		}
	}
	probe := &jobs.Job{Params: params}
	if params[jobs.ParamSource] != "" {
		if _, _, err := jobSource(probe); err != nil {
			return err
		}
	}
	_, err := jobTarget(probe)
	return err
}

func newJobCreateCmd(f *jobFlags) *cobra.Command {
	var (
		source, target, users, mappingPath, connectionID string
		encrypt                                          []string
		publish                                          string
		upsert                                           bool
		p                                                = map[string]*string{}
	)

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Queue a job, checking its connectors and credentials first",
		Long: "Queue a job that exports from --source (or starts from an existing --users file), " +
			"validates, imports into --target, and verifies. Credentials are never stored with the job: " +
			"they are read from the environment each time a step runs, so the same variables must be set for `job run`.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if connectionID != "" && *p[paramConnection] != "" {
				return fmt.Errorf("--connection-id and --connection are mutually exclusive")
			}
			params := map[string]string{jobs.ParamTarget: target, jobs.ParamUsers: users}
			set := func(k, v string) {
				if v != "" {
					params[k] = v
				}
			}
			set(jobs.ParamSource, source)
			set(jobs.ParamMapping, mappingPath)
			set(jobs.ParamConnectionID, connectionID)
			set(jobs.ParamPublish, publish)
			if len(encrypt) > 0 {
				if _, err := storage.ParseRecipients(encrypt); err != nil {
					return err
				}
				params[jobs.ParamEncrypt] = strings.Join(encrypt, ",")
			}
			if upsert {
				params[jobs.ParamUpsert] = paramTrue
			}
			for k, v := range p {
				set(k, *v)
			}

			// A server checks the params itself, against its own
			// environment, and starts the job as soon as it's queued.
			if c := f.client(); c != nil {
				j, err := c.Create(cmd.Context(), params)
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), j.ID)
				return nil
			}

			if err := checkJobParams(params); err != nil {
				return err
			}
			r, err := f.runner()
			if err != nil {
				return err
			}
			j, err := r.Create(params)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), j.ID)
			return nil
		},
	}

	fl := cmd.Flags()
	fl.StringVar(&source, "source", "", "source connector name: flatfile|sql|kratos|keycloak|firebase|auth0|azure-ad-b2c|ldap|activedirectory|scim|sap-cdc|"+strings.Join(appsource.Names(), "|")+" (default: no export, start from the existing --users file)")
	fl.StringVar(&target, "target", "", "target connector name: auth0|kratos|keycloak|firebase|cognito|scim|sap-cdc|"+strings.Join(appsource.TargetNames(), "|"))
	fl.StringVar(&users, "users", "", "CMF users file: written by the export, read by the other steps (.gz is gzipped)")
	fl.StringVar(&mappingPath, "mapping", "", "mapping.yaml path (optional)")
	fl.BoolVar(&upsert, "upsert", false, "allow re-running the import against existing users")
	fl.StringArrayVar(&encrypt, "encrypt", nil, "encrypt every file the job writes to this recipient, repeatable: age:<recipient>; only recipients are stored with the job, and `job run` reads them back with --identity")
	fl.StringVar(&connectionID, "connection-id", "", "Auth0 database connection ID")
	fl.StringVar(&publish, "publish", "", "when the job finishes or fails, upload its reports and manifest under <prefix>/<job-id>/, a path or storage URI (s3://, gs://, azblob://, sftp://), encrypted to the --encrypt recipients; with an index.json listing them")
	strParam := func(key, flag, usage string) {
		p[key] = new(string)
		fl.StringVar(p[key], flag, "", usage)
	}
	strParam(paramInput, "in", "input file (flatfile source), or a kc.sh export realm file or directory (keycloak source)")
	strParam(paramFormat, "format", "input format: csv|json (flatfile source; default csv)")
	strParam(paramSourceMapping, "source-mapping", "mapping.yaml path renaming the file's own columns into CMF fields (flatfile source)")
	strParam(paramOrganizations, "organizations", "organizations file, mapped by the organizations section of --source-mapping (flatfile source)")
	strParam(paramRoles, "roles", "roles file, mapped by the roles section of --source-mapping (flatfile source)")
	strParam(paramMemberships, "memberships", "memberships file (user_id, organization, role), joined into the users (flatfile source)")
	strParam(paramDriver, "driver", "database engine (sql and application sources)")
	strParam(paramURL, "url", "directory URL, ldaps://host[:port] (ldap source; the bind password is read from $LDAP_BIND_PASSWORD), or SCIM base URL (scim)")
	strParam(paramBaseDN, "base-dn", "DN users are searched under (ldap source)")
	strParam(paramBindDN, "bind-dn", "DN to bind as (ldap source)")
	strParam(paramStartTLS, "starttls", "upgrade an ldap:// connection to TLS, when \"true\" (ldap source)")
	strParam(paramInsecure, "insecure", "allow ldap:// without TLS, when \"true\" (ldap source)")
	strParam(paramCAFile, "ca-file", "PEM certificate authorities to check the server with (ldap source)")
	strParam(paramGroupsAs, "groups-as", "what the groups become: organizations|roles|none (ldap source)")
	strParam(paramGroupBaseDN, "group-base-dn", "DN groups are searched under (ldap source)")
	strParam(paramGroupFilter, "group-filter", "LDAP filter selecting the groups (ldap source)")
	strParam(paramTokenURL, "token-url", "OAuth token endpoint (scim; credentials are read from $SCIM_TOKEN or $SCIM_CLIENT_ID and $SCIM_CLIENT_SECRET)")
	strParam(paramAPIKey, "api-key", "site API key (or $SAP_CDC_API_KEY; sap-cdc; the secret is read from $SAP_CDC_SECRET)")
	strParam(paramDataCenter, "data-center", "site data center (or $SAP_CDC_DATA_CENTER; sap-cdc)")
	strParam(paramUserKey, "user-key", "application userKey (or $SAP_CDC_USER_KEY; sap-cdc)")
	strParam(paramDSNFile, "dsn-file", "file holding the database DSN; without it, $SQL_DSN is read when the export runs (sql and application sources)")
	strParam(paramQuery, "query", "SQL selecting the users, or @file.sql (sql and application sources)")
	strParam(paramTablePrefix, "table-prefix", "prefix of the application's table names (application sources)")
	strParam(paramOrgsQuery, "organizations-query", "SQL selecting the organizations, or @file.sql (sql source)")
	strParam(paramRolesQuery, "roles-query", "SQL selecting the roles, or @file.sql (sql source)")
	strParam(paramMembersQuery, "memberships-query", "SQL selecting the memberships (user_id, organization, role), or @file.sql (sql source)")
	strParam(paramTargetDriver, "target-driver", "database engine (application targets)")
	strParam(paramTargetDSNFile, "target-dsn-file", "file holding the target database's DSN; without it, $TARGET_SQL_DSN is read when the job runs (application targets)")
	strParam(paramTargetTablePrefix, "target-table-prefix", "prefix of the application's table names (application targets)")
	strParam(paramTargetTables, "target-tables", "the application's renamed tables, comma-separated name=renamed pairs (application targets)")
	strParam(paramAdminURL, "admin-url", "Kratos Admin API base URL (or $KRATOS_ADMIN_URL)")
	strParam(paramSchemaID, "schema-id", "Kratos identity schema ID to create identities against (default \"default\")")
	strParam(paramSchemaFile, "schema-file", "Kratos identity schema JSON path, to check traits against (kratos target)")
	strParam(paramConnection, "connection", "Auth0 database connection name (default: the tenant's only database connection)")
	strParam(paramConnectionConfig, "connection-config", "Auth0 connection JSON path, to tighten username/identifier rules (auth0 target)")
	strParam(paramExportConnection, "export-connection-id", "export only the users of this Auth0 connection (auth0 source)")
	strParam(paramExportFields, "export-fields", "export only these Auth0 user attributes, comma-separated (auth0 source)")
	strParam(paramExportLimit, "export-limit", "export at most this many users (auth0 and azure-ad-b2c sources)")
	strParam(paramExportOrgs, "export-organizations", "also export organizations, roles and memberships, when \"true\" (auth0, keycloak and firebase sources)")
	strParam(paramGroupsAsOrgs, "export-groups-as-organizations", "take the organizations from the top-level groups, when \"true\" (keycloak source)")
	strParam(paramClientRoles, "export-client-roles", "also export the clients' roles, when \"true\" (keycloak source)")
	strParam(paramTenant, "tenant", "Azure AD B2C tenant domain or directory ID (or $AZURE_TENANT_ID; azure-ad-b2c source)")
	strParam(paramExtensionAttrs, "extension-attributes", "B2C custom attributes to export, by Graph name, comma-separated (azure-ad-b2c source)")
	strParam(paramFilter, "filter", "filter limiting the exported users: OData (azure-ad-b2c source) or LDAP (ldap source)")
	strParam(paramUserPoolID, "user-pool-id", "Cognito user pool ID (or $COGNITO_USER_POOL_ID; cognito target)")
	strParam(paramRegion, "region", "AWS region (or $AWS_REGION; default: the user pool ID's; cognito target)")
	strParam(paramEndpointURL, "endpoint-url", "Cognito API URL, to reach an emulator (or $AWS_ENDPOINT_URL_COGNITO_IDP; cognito target)")
	strParam(paramHashRounds, "hash-rounds", "Firebase project's scrypt rounds (firebase source; default 8)")
	strParam(paramHashMemCost, "hash-mem-cost", "Firebase project's scrypt memory cost (firebase source; default 14)")
	_ = cmd.MarkFlagRequired("target")
	_ = cmd.MarkFlagRequired("users")
	return cmd
}

func newJobRunCmd(f *jobFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "run <id>",
		Short: "Run a job to completion, or resume it where an interrupted run left off",
		Long: "Run a job to completion, or resume it where an interrupted run left off. " +
			"With --api-url the server runs its jobs on its own as soon as they are created: " +
			"this only waits for the job to finish, and interrupting it leaves the job running.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := args[0]
			// An interrupt cancels the run instead of killing the process,
			// leaving the job in the state it was interrupted in.
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			bar := progress.New(cmd.ErrOrStderr())
			defer bar.Done()
			ctx = progress.NewContext(ctx, bar)
			stage := func(j *jobs.Job) {
				switch {
				case j.State.Terminal():
					bar.Done()
				case j.State != jobs.Queued:
					bar.Stage(string(j.State), 0)
				}
			}

			var (
				j   *jobs.Job
				err error
			)
			if c := f.client(); c != nil {
				last := jobs.State("")
				j, err = c.Wait(ctx, id, pollInterval, func(j *jobs.Job) {
					if j.State != last {
						last = j.State
						stage(j)
					}
				})
			} else {
				var r *jobs.Runner
				if r, err = f.runner(); err != nil {
					return err
				}
				r.OnState = stage
				j, err = r.Run(ctx, id)
			}
			bar.Done()
			if j != nil {
				printJob(cmd.OutOrStdout(), j)
				recordJobRun(cmd.Context(), j, f.client() != nil)
			}
			if err != nil {
				if ctx.Err() != nil {
					if f.client() != nil {
						return fmt.Errorf("interrupted: the job keeps running on the server; wait for it with `iamigrate job run %s`", id)
					}
					return fmt.Errorf("interrupted: resume with `iamigrate job run %s`", id)
				}
				return err
			}
			if j.State == jobs.Failed {
				return fmt.Errorf("job %s failed while %s: %s (fix the cause, then `iamigrate job retry %s` and `iamigrate job run %s`)",
					j.ID, j.FailedIn, j.Error, j.ID, j.ID)
			}
			return nil
		},
	}
}

func newJobRetryCmd(f *jobFlags) *cobra.Command {
	var from string
	cmd := &cobra.Command{
		Use:   "retry <id>",
		Short: "Put a failed job back in a state, ready for `job run`",
		Long: "Put a failed job back in the state it failed in, keeping the results of the earlier steps " +
			"and the import's progress. With --from, go back to an earlier state instead, for a failure whose " +
			"cause is upstream (a validation problem that only exporting again fixes); that discards the " +
			"results of the state and of the steps after it. Not available with --api-url.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var j *jobs.Job
			if c := f.client(); c != nil {
				// The server runs the job again as soon as it's put back.
				var err error
				if j, err = c.Retry(cmd.Context(), args[0], jobs.State(from)); err != nil {
					return err
				}
			} else {
				r, err := f.runner()
				if err != nil {
					return err
				}
				if j, err = r.Retry(args[0], jobs.State(from)); err != nil {
					return err
				}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "job %s: %s\n", j.ID, j.State)
			return nil
		},
	}
	cmd.Flags().StringVar(&from, "from", "", "state to go back to: exporting|validating|importing|verifying (default: the state the job failed in)")
	return cmd
}

// loadJob reads a job from the server --api-url names, or from the jobs
// directory.
func newJobDeliverCmd(f *jobFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "deliver <id>",
		Short: "Redeliver the durable hook calls a job has waiting",
		Long: "Redeliver the calls of a notify event configured with `delivery: durable` that their handler " +
			"hasn't accepted yet, with the event IDs they had, in the order they were queued. A job keeps them " +
			"whatever state it ends in, and `job run` redelivers them too. It fails while some are still " +
			"waiting, so it can be retried until its handler is back. With --api-url the server delivers, " +
			"with the hooks it was started with.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var delivered, pending int
			if c := f.client(); c != nil {
				rep, err := c.Deliver(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				delivered, pending = rep.Delivered, rep.Pending
			} else {
				r, err := f.runner()
				if err != nil {
					return err
				}
				ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
				defer stop()
				rep, err := r.Deliver(ctx, args[0])
				if err != nil {
					return err
				}
				delivered, pending = rep.Delivered, rep.Pending
			}
			fmt.Fprintf(cmd.OutOrStdout(), "job %s: %d delivered, %d still waiting\n", args[0], delivered, pending)
			if pending > 0 {
				return fmt.Errorf("%d call(s) of job %s are still waiting for their handler", pending, args[0])
			}
			return nil
		},
	}
}

func (f *jobFlags) loadJob(ctx context.Context, id string) (*jobs.Job, error) {
	if c := f.client(); c != nil {
		return c.Get(ctx, id)
	}
	r, err := f.runner()
	if err != nil {
		return nil, err
	}
	return r.Store.Load(id)
}

func newJobStatusCmd(f *jobFlags) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status <id>",
		Short: "Show where a job is and what each finished step found",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			j, err := f.loadJob(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(cmd.OutOrStdout(), j)
			}
			printJob(cmd.OutOrStdout(), j)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the whole job record as JSON")
	return cmd
}

func newJobReportCmd(f *jobFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "report <id>",
		Short: "Print what a finished job's steps found, as JSON",
		Long: "Print the manifest, validation problems, import report and verification of a job that is done " +
			"or failed, as JSON: what `GET /jobs/{id}/report` answers. Fails for a job that is still running.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if c := f.client(); c != nil {
				r, err := c.Report(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				return printJSON(cmd.OutOrStdout(), r)
			}
			j, err := f.loadJob(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if !j.State.Terminal() {
				return fmt.Errorf("job %s is still %s", j.ID, j.State)
			}
			return printJSON(cmd.OutOrStdout(), api.NewReport(j))
		},
	}
}

func printJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Fprintln(w, string(b))
	return nil
}

func printJob(w io.Writer, j *jobs.Job) {
	fmt.Fprintf(w, "job %s: %s\n", j.ID, j.State)
	if j.State == jobs.Failed {
		fmt.Fprintf(w, "  failed in %s: %s\n", j.FailedIn, j.Error)
	}
	if j.Manifest != nil {
		fmt.Fprintf(w, "  exported: %d users (%d skipped)\n", j.Manifest.RecordCount, len(j.Manifest.SkippedRecords))
	}
	if p := j.Published; p != nil {
		if p.Error != "" {
			fmt.Fprintf(w, "  published: failed to %s: %s\n", storage.Redact(p.Location), p.Error)
		} else {
			fmt.Fprintf(w, "  published: %s (%d files)\n", storage.Redact(p.Location), len(p.Files))
		}
		for _, s := range p.Skipped {
			fmt.Fprintf(w, "   not published: %s\n", s)
		}
	}
	if len(j.Problems) > 0 {
		fmt.Fprintf(w, "  validate: %d problem(s)\n", len(j.Problems))
		for _, p := range j.Problems {
			fmt.Fprintln(w, "   -", p)
		}
	}
	if len(j.Warnings) > 0 {
		fmt.Fprintf(w, "  validate: %d warning(s)\n", len(j.Warnings))
		for _, p := range j.Warnings {
			fmt.Fprintln(w, "   -", p)
		}
	}
	if j.Report != nil {
		duplicated := 0
		byCode := map[string]int{}
		for _, f := range j.Report.Failed {
			if f.Code == auth0.DuplicatedUserCode {
				duplicated++
			} else {
				byCode[f.Code]++
			}
		}
		fmt.Fprintf(w, "  imported: %d succeeded, %d already exist, %d failed\n",
			len(j.Report.Succeeded), duplicated, len(j.Report.Failed)-duplicated)
		if n := len(j.Report.Upserted); n > 0 {
			fmt.Fprintf(w, "  updated: %d replaced (already existed)\n", n)
		}
		if n := len(j.Report.Merged); n > 0 {
			fmt.Fprintf(w, "  updated: %d merged (already existed)\n", n)
		}
		if n := len(j.Report.Skipped); n > 0 {
			fmt.Fprintf(w, "  skipped: %d (see the report)\n", n)
		}
		codes := make([]string, 0, len(byCode))
		for c := range byCode {
			codes = append(codes, c)
		}
		sort.Strings(codes)
		for _, c := range codes {
			fmt.Fprintf(w, "   %d failed: %s\n", byCode[c], c)
		}
	} else if n := len(j.Chunks); n > 0 {
		done := 0
		for _, c := range j.Chunks {
			if c.Done {
				done++
			}
		}
		fmt.Fprintf(w, "  import in progress: %d of %d known chunk(s) finished\n", done, n)
	}
	if j.Diff != nil {
		fmt.Fprintf(w, "  verify: %d found of %d, %d missing, %d with drift\n",
			j.Diff.TargetCount, j.Diff.SourceCount, len(j.Diff.MissingInTarget), len(j.Diff.AttributeDrift))
	}
	if u := j.Undelivered(); len(u) > 0 {
		hooksNames := make([]string, 0, len(u))
		for h := range u {
			hooksNames = append(hooksNames, h)
		}
		sort.Strings(hooksNames)
		parts := make([]string, len(hooksNames))
		for i, h := range hooksNames {
			parts[i] = fmt.Sprintf("%d %s", u[h], h)
		}
		fmt.Fprintf(w, "  undelivered: %s (`iamigrate job deliver %s` redelivers them)\n", strings.Join(parts, ", "), j.ID)
	}
	if len(j.Hooks) > 0 {
		fmt.Fprintf(w, "  hooks: %d vetoed, failed, ignored or changed\n", len(j.Hooks))
		for _, h := range j.Hooks {
			fmt.Fprintf(w, "   - %s in %s: %s: %s\n", h.Hook, h.State, h.Outcome, h.Reason)
		}
	}
}

// jobRuns counts how `job run` ended, by final state, the step a failed job
// stopped in ("none" otherwise) and whether a server ran it
// (Argvio catalog). States and steps are jobs' own fixed set.
var jobRuns = argvio.NewCounter("job.run", argvio.Dims("state", "failed_in", "runner"))

func recordJobRun(ctx context.Context, j *jobs.Job, remote bool) {
	state, failedIn := jobOutcome(j)
	runner := "local"
	if remote {
		runner = "server"
	}
	jobRuns.Add(ctx, 1, state, failedIn, runner)
}

func jobOutcome(j *jobs.Job) (state, failedIn string) {
	states := []string{string(jobs.Queued), string(jobs.Exporting), string(jobs.Validating),
		string(jobs.Importing), string(jobs.Verifying), string(jobs.Done), string(jobs.Failed)}
	failedIn = "none"
	if j.State == jobs.Failed {
		failedIn = telemetryx.Vocab(string(j.FailedIn), states...)
	}
	return telemetryx.Vocab(string(j.State), states...), failedIn
}
