package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/appsource"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/connector/cognito"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/connector/sapcdc"
	"github.com/cerberauth/iamigrate/pkg/connector/scim"
	"github.com/cerberauth/iamigrate/pkg/exportpass"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/ids"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/cerberauth/iamigrate/pkg/strategy"
	"github.com/spf13/cobra"
)

// loadHooks returns the Dispatcher of the hooks file at path, nil for no
// path, which fires no hooks.
func loadHooks(path string) (*hooks.Dispatcher, error) {
	if path == "" {
		return nil, nil
	}
	cfg, err := hooks.Load(path)
	if err != nil {
		return nil, err
	}
	d, err := hooks.New(cfg)
	if err != nil {
		return nil, err
	}
	openHooksMu.Lock()
	openHooks = append(openHooks, d)
	openHooksMu.Unlock()
	return d, nil
}

var (
	openHooksMu sync.Mutex
	openHooks   []*hooks.Dispatcher
)

// closeHooks stops what the loaded hooks started, the programs of exec
// handlers, once the command is over.
func closeHooks() {
	openHooksMu.Lock()
	defer openHooksMu.Unlock()
	for _, d := range openHooks {
		_ = d.Close()
	}
	openHooks = nil
}

// addHooksFlag gives cmd, and its subcommands, a --hooks flag, and puts
// the Dispatcher of the hooks file it names in the command's context before
// it runs, for the steps to fire their events through.
func addHooksFlag(cmd *cobra.Command) {
	var path string
	cmd.PersistentFlags().StringVar(&path, "hooks", "", "hooks.yaml path: the hooks this command fires")
	chainPreRun(cmd, func(c *cobra.Command, args []string) error {
		d, err := loadHooks(path)
		if err != nil || d == nil {
			return err
		}
		if err := d.CheckStandalone(); err != nil {
			return err
		}
		c.SetContext(hooks.WithDispatcher(c.Context(), d))
		return nil
	})
}

// offlineTarget returns the target connector name, unconfigured: enough for
// what it declares (Name, Capabilities), not to reach it.
func offlineTarget(name string) (connector.TargetConnector, error) {
	switch name {
	case auth0.Name:
		return &auth0.Connector{}, nil
	case kratos.Name:
		return &kratos.Connector{}, nil
	case keycloak.Name:
		return &keycloak.Connector{}, nil
	case firebase.Name:
		return &firebase.Connector{}, nil
	case cognito.Name:
		return &cognito.Connector{}, nil
	case scim.Name:
		return &scim.Connector{}, nil
	case sapcdc.Name:
		return &sapcdc.Connector{}, nil
	}
	if appsource.HasTarget(name) {
		return appsource.NewTarget(name, appsource.TargetOptions{})
	}
	return nil, fmt.Errorf("unsupported --target %q (supports %s, \"auth0\", \"kratos\", \"keycloak\", \"firebase\", \"cognito\", \"scim\", and \"sap-cdc\")", name, quotedNames(appsource.TargetNames()))
}

// exportPass returns the export-side strategies of m (export.user,
// ids.target), nil if it has none. IDs are assigned for m's target.
func exportPass(ctx context.Context, m mapping.Mapping) (*exportpass.Pass, error) {
	if !m.IDs.Target.Assigns() && m.Strategies[strategy.ExportUser].Handler == "" {
		return nil, nil
	}
	d := hooks.FromContext(ctx)
	set, err := strategy.New(strategy.Only(m, strategy.ExportUser), d)
	if err != nil {
		return nil, err
	}
	var a *ids.Assigner
	if m.IDs.Target.Assigns() {
		tc, err := offlineTarget(m.Target)
		if err != nil {
			return nil, fmt.Errorf("mapping: ids.target needs the mapping's target: %w", err)
		}
		if a, err = ids.NewAssigner(m.IDs.Target, tc.Name(), tc.Capabilities(), d); err != nil {
			return nil, err
		}
	}
	return exportpass.New(set, a), nil
}

// rewriteExport rewrites the users file in to out through pass.
func rewriteExport(ctx context.Context, pass *exportpass.Pass, in string, out io.Writer, newWriter func(io.Writer) *cmf.Writer, manifest *connector.Manifest, observe func(cmf.User)) error {
	r, closeIn, err := openReader(ctx, in)
	if err != nil {
		return err
	}
	defer closeIn()
	w := newWriter(out)
	w.Observe(observe)
	if err := pass.Rewrite(ctx, r, w, manifest); err != nil {
		return err
	}
	return w.Close()
}

// conflicts applies m's conflict.on_duplicate to an import's report, once
// m is known to suit the target.
func conflicts(m mapping.Mapping, target string, report *connector.ImportReport) error {
	tc, err := offlineTarget(target)
	if err != nil {
		return err
	}
	importprep.Conflicts(m, tc, report)
	return nil
}

// resolveConflicts settles the users the target already had after an
// import: the import.conflict handler's decisions, then the mapping's
// conflict.on_duplicate. in is the CMF users file the import read.
func resolveConflicts(ctx context.Context, m mapping.Mapping, target connector.TargetConnector, report *connector.ImportReport, opts connector.ImportOptions, in string) error {
	users := func() (*cmf.Reader, func(), error) { return openReader(ctx, in) }
	if err := importprep.ResolveConflicts(ctx, m, target, report, opts, users); err != nil {
		return err
	}
	return conflicts(m, target.Name(), report)
}

// checkImportMapping checks m suits the target an import command runs
// against, and the users at in, before anything is sent (an upsert it can't
// do, say).
func checkImportMapping(ctx context.Context, m mapping.Mapping, target, in string) error {
	tc, err := offlineTarget(target)
	if err != nil {
		return err
	}
	if err := importprep.Check(m, tc); err != nil {
		return err
	}
	r, closeFn, err := openReader(ctx, in)
	if err != nil {
		return err
	}
	defer closeFn()
	return importprep.CheckLinked(r, m, tc.Capabilities())
}

// addVerifyFlags gives cmd, and its subcommands, the --mapping and --report
// flags of the verify strategies (see verifyOptions).
func addVerifyFlags(cmd *cobra.Command) {
	cmd.PersistentFlags().String("mapping", "", "mapping.yaml path: its verify.lookup and verify.compare strategies (optional)")
	cmd.PersistentFlags().String("report", "", "import-report.json of the import to verify: its target IDs, for verify.lookup's target_id (optional)")
}

// verifyOptions returns ctx carrying the mapping and import report the
// --mapping and --report flags name, for reconcile.Run.
func verifyOptions(cmd *cobra.Command, ctx context.Context) (context.Context, error) {
	var m mapping.Mapping
	var report *connector.ImportReport
	if p, _ := cmd.Flags().GetString("mapping"); p != "" {
		var err error
		if m, err = mapping.Load(p); err != nil {
			return ctx, err
		}
		if err := strategy.Check(m); err != nil {
			return ctx, err
		}
	}
	if p, _ := cmd.Flags().GetString("report"); p != "" {
		b, err := storage.ReadFile(cmd.Context(), p)
		if err != nil {
			return ctx, err
		}
		report = &connector.ImportReport{}
		if err := json.Unmarshal(b, report); err != nil {
			return ctx, fmt.Errorf("reading %s: %w", p, err)
		}
	}
	return reconcile.WithOptions(ctx, reconcile.OptionsFor(m, report)), nil
}
