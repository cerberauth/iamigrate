package importprep

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/strategy"
)

// What an import.conflict handler can answer for a user the target already
// has.
const (
	ConflictSkip   = "skip"
	ConflictUpsert = "upsert"
	ConflictMerge  = "merge"
	ConflictFail   = "fail"
)

// Users reopens the CMF users an import read, for ResolveConflicts to find
// the ones in conflict again. The function it returns closes the reader.
type Users func() (*cmf.Reader, func(), error)

// ResolveConflicts applies m's import.conflict strategy to a finished
// import's report: the users the target says it already had (the report's
// Failed entries it recognizes as conflicts) are sent to the handler in
// batches, each with the user as it would have been imported (without
// credentials) and the record the target has, and the handler answers
//
//	{"action": "skip" | "upsert" | "merge" | "fail", "reason": "..."}
//
// skip moves the user from Failed to Skipped, fail leaves it failed, and
// upsert and merge import the users again, as a second pass through the
// target's Import with its Upsert or Merge option, so every strategy of the
// mapping applies to them as it did the first time. A user updated is moved
// from Failed to Succeeded and listed under Upserted or Merged.
//
// The handler is asked again whenever the import runs again, so it must
// answer the same for the same user and record. With no handler for the
// strategy, or no conflict, the report is left as it is.
func ResolveConflicts(ctx context.Context, m mapping.Mapping, target connector.TargetConnector, report *connector.ImportReport, opts connector.ImportOptions, users Users) error {
	if m.Strategies[strategy.ImportConflict].Handler == "" {
		return nil
	}
	cd, ok := target.(connector.ConflictDetector)
	finder, ok2 := target.(connector.ExistingFinder)
	if !ok || !ok2 {
		return fmt.Errorf("mapping: strategies: %s: %s can't tell a conflict or show the user it has", strategy.ImportConflict, target.Name())
	}
	var conflicts []connector.ImportError
	for _, e := range report.Failed {
		if cd.IsConflict(e) {
			conflicts = append(conflicts, e)
		}
	}
	if len(conflicts) == 0 {
		return nil
	}
	set, err := strategy.New(strategy.Only(m, strategy.ImportConflict), hooks.FromContext(ctx))
	if err != nil {
		return err
	}

	byID, err := findUsers(users, conflicts)
	if err != nil {
		return err
	}
	items := make([]hooks.Item, 0, len(conflicts))
	for _, e := range conflicts {
		u, ok := byID[e.SourceID]
		if !ok {
			continue
		}
		item := map[string]any{"user": strategy.UserView(u), "existing": nil, "target_id": ""}
		existing, found, err := finder.Existing(ctx, u)
		if err != nil {
			return fmt.Errorf("%s: %s: %w", strategy.ImportConflict, e.SourceID, err)
		}
		if found {
			item["existing"], item["target_id"] = existing.Record, existing.ID
		}
		items = append(items, hooks.Item{Key: e.SourceID, Data: item})
	}
	res, err := set.Resolve(ctx, strategy.ImportConflict, items)
	if err != nil || res == nil {
		// the handler failed and its on_failure is ignore: the conflicts
		// stay as they were
		return err
	}

	caps := target.Capabilities()
	groups := map[string][]cmf.User{}
	skipped := map[string]string{}
	for _, e := range conflicts {
		raw, ok := res[e.SourceID]
		if !ok {
			continue
		}
		var a struct {
			Action string `json:"action"`
			Reason string `json:"reason"`
		}
		if err := strategy.Decode(strategy.ImportConflict, e.SourceID, raw, &a); err != nil {
			return err
		}
		switch a.Action {
		case "", ConflictFail:
		case ConflictSkip:
			skipped[e.SourceID] = a.Reason
		case ConflictUpsert:
			if !caps.SupportsUpsert {
				return fmt.Errorf("%s: %s: %s can't update an existing user: the action can't be upsert", strategy.ImportConflict, e.SourceID, target.Name())
			}
			groups[ConflictUpsert] = append(groups[ConflictUpsert], byID[e.SourceID])
		case ConflictMerge:
			if !caps.SupportsMerge {
				return fmt.Errorf("%s: %s: %s can't merge into an existing user: the action can't be merge", strategy.ImportConflict, e.SourceID, target.Name())
			}
			groups[ConflictMerge] = append(groups[ConflictMerge], byID[e.SourceID])
		default:
			return fmt.Errorf("%s: %s: unknown action %q (skip, upsert, merge or fail)", strategy.ImportConflict, e.SourceID, a.Action)
		}
	}

	// the second pass, upserts then merges
	resolved := map[string]connector.ImportError{} // source ID -> its Failed entry, replaced or removed
	removed := map[string]bool{}
	var partial []connector.ImportError // what an updated user is left without
	for _, action := range []string{ConflictUpsert, ConflictMerge} {
		us := groups[action]
		if len(us) == 0 {
			continue
		}
		sub, err := reimport(ctx, target, m, opts, action, us)
		if err != nil {
			return err
		}
		for _, id := range sub.Succeeded {
			removed[id] = true
		}
		for _, e := range sub.Failed {
			if removed[e.SourceID] {
				partial = append(partial, e)
				continue
			}
			resolved[e.SourceID] = e
		}
		for _, e := range sub.Skipped {
			removed[e.SourceID] = true
			report.Skipped = append(report.Skipped, e)
		}
		report.Succeeded = append(report.Succeeded, sub.Succeeded...)
		report.Upserted = append(report.Upserted, sub.Upserted...)
		report.Merged = append(report.Merged, sub.Merged...)
		for src, id := range sub.TargetIDs {
			report.SetTargetID(src, id)
		}
		report.PendingLinks = append(report.PendingLinks, sub.PendingLinks...)
		report.LinkedPasswordResets = append(report.LinkedPasswordResets, sub.LinkedPasswordResets...)
		report.DroppedIdentifiers = append(report.DroppedIdentifiers, sub.DroppedIdentifiers...)
		report.RequiresPasswordReset = append(report.RequiresPasswordReset, sub.RequiresPasswordReset...)
		report.RequiresReenrollment = append(report.RequiresReenrollment, sub.RequiresReenrollment...)
		report.RequiresRecoveryCodeRegen = append(report.RequiresRecoveryCodeRegen, sub.RequiresRecoveryCodeRegen...)
	}

	failed := report.Failed[:0:0]
	for _, e := range report.Failed {
		if reason, ok := skipped[e.SourceID]; ok {
			if reason != "" {
				e.Message = reason
			}
			report.Skipped = append(report.Skipped, e)
			continue
		}
		if removed[e.SourceID] {
			continue
		}
		if r, ok := resolved[e.SourceID]; ok {
			e = r
		}
		failed = append(failed, e)
	}
	failed = append(failed, partial...)
	report.Failed = failed
	return nil
}

// findUsers reads the users of the conflicting entries back.
func findUsers(users Users, conflicts []connector.ImportError) (map[string]cmf.User, error) {
	want := map[string]bool{}
	for _, e := range conflicts {
		want[e.SourceID] = true
	}
	r, closeFn, err := users()
	if err != nil {
		return nil, err
	}
	defer closeFn()
	found := map[string]cmf.User{}
	for len(found) < len(want) {
		u, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if want[u.SourceID] {
			found[u.SourceID] = u
		}
	}
	return found, nil
}

// reimport imports us again, as the target's Import with Upsert or Merge.
func reimport(ctx context.Context, target connector.TargetConnector, m mapping.Mapping, opts connector.ImportOptions, action string, us []cmf.User) (connector.ImportReport, error) {
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	for _, u := range us {
		if err := w.WriteUser(u); err != nil {
			return connector.ImportReport{}, err
		}
	}
	if err := w.Close(); err != nil {
		return connector.ImportReport{}, err
	}
	r, err := cmf.NewReader(&buf)
	if err != nil {
		return connector.ImportReport{}, err
	}
	defer r.Close()
	opts.Upsert, opts.Merge = action == ConflictUpsert, action == ConflictMerge
	opts.Organizations, opts.Roles = nil, nil
	return target.Import(ctx, r, m, opts)
}
