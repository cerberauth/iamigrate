package importprep_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// updatingTarget is a target that has a user for every source ID in has, and
// records the second-pass imports it is asked for.
type updatingTarget struct {
	connector.TargetConnector
	caps connector.Capabilities
	has  map[string]string // source ID -> target ID

	mu       sync.Mutex
	imports  []connector.ImportOptions
	sent     [][]string
	fail     map[string]bool // source IDs whose update fails
	unlinked map[string]bool // source IDs updated without a linked identity
}

func (*updatingTarget) Name() string                            { return "updating" }
func (u *updatingTarget) Capabilities() connector.Capabilities  { return u.caps }
func (*updatingTarget) IsConflict(e connector.ImportError) bool { return e.Code == "DUP" }

func (u *updatingTarget) Existing(_ context.Context, usr cmf.User) (connector.ExistingUser, bool, error) {
	id, ok := u.has[usr.SourceID]
	if !ok {
		return connector.ExistingUser{}, false, nil
	}
	return connector.ExistingUser{ID: id, Record: map[string]any{"name": "existing " + usr.SourceID}}, true, nil
}

func (u *updatingTarget) Import(_ context.Context, r *cmf.Reader, _ mapping.Mapping, opts connector.ImportOptions) (connector.ImportReport, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.imports = append(u.imports, opts)
	var rep connector.ImportReport
	var ids []string
	for {
		usr, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		if err != nil {
			return rep, err
		}
		ids = append(ids, usr.SourceID)
		if u.fail[usr.SourceID] {
			rep.Failed = append(rep.Failed, connector.ImportError{SourceID: usr.SourceID, Code: "REQUEST_ERROR", Message: "update refused"})
			continue
		}
		rep.Succeeded = append(rep.Succeeded, usr.SourceID)
		rep.SetTargetID(usr.SourceID, u.has[usr.SourceID])
		if opts.Merge {
			rep.Merged = append(rep.Merged, usr.SourceID)
		} else {
			rep.Upserted = append(rep.Upserted, usr.SourceID)
		}
		rep.RequiresPasswordReset = append(rep.RequiresPasswordReset, usr.SourceID)
		if u.unlinked[usr.SourceID] {
			rep.Failed = append(rep.Failed, connector.ImportError{SourceID: usr.SourceID, Code: "LINK_FAILED"})
			rep.PendingLinks = append(rep.PendingLinks, connector.PendingLink{SourceID: usr.SourceID, Provider: "google", Subject: "1"})
		}
	}
	u.sent = append(u.sent, ids)
	return rep, nil
}

func usersFile(t *testing.T, ids ...string) importprep.Users {
	t.Helper()
	var buf bytes.Buffer
	w := cmf.NewPlainWriter(&buf)
	for _, id := range ids {
		require.NoError(t, w.WriteUser(cmf.User{CMFVersion: cmf.Version, SourceID: id, Username: id,
			Emails:   []cmf.Contact{{Value: id + "@example.com", Primary: true}},
			Password: &cmf.Password{Algorithm: cmf.AlgBcrypt, Portable: true, Hash: cmf.HashValue{Value: "$2a$10$secret", Encoding: cmf.EncodingUTF8}}}))
	}
	require.NoError(t, w.Close())
	raw := buf.Bytes()
	return func() (*cmf.Reader, func(), error) {
		r, err := cmf.NewReader(bytes.NewReader(raw))
		return r, func() { r.Close() }, err
	}
}

// decider is a webhook answering import.conflict from a table.
func decider(t *testing.T, answers map[string]map[string]any) (context.Context, *[]map[string]any) {
	t.Helper()
	var mu sync.Mutex
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var env map[string]any
		require.NoError(t, json.Unmarshal(b, &env))
		items := env["data"].(map[string]any)["items"].(map[string]any)
		res := map[string]any{}
		mu.Lock()
		for k, it := range items {
			got = append(got, map[string]any{"key": k, "item": it})
			res[k] = answers[k]
		}
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("CONFLICT_SECRET", "s")
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {h: {webhook: {url: '" + srv.URL + "', secret_env: CONFLICT_SECRET, batch_size: 2}}}"))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)
	return hooks.WithDispatcher(context.Background(), d), &got
}

func conflictMapping() mapping.Mapping {
	return mapping.Mapping{Strategies: map[string]mapping.StrategyRef{"import.conflict": {Handler: "h"}}}
}

func TestResolveConflictsAppliesEachDecision(t *testing.T) {
	ctx, got := decider(t, map[string]map[string]any{
		"a": {"action": "skip", "reason": "already migrated"},
		"b": {"action": "upsert"},
		"c": {"action": "merge"},
		"d": {"action": "fail"},
		"e": {"action": "merge"},
	})
	target := &updatingTarget{
		caps: connector.Capabilities{SupportsUpsert: true, SupportsMerge: true},
		has:  map[string]string{"a": "t-a", "b": "t-b", "c": "t-c", "d": "t-d", "e": "t-e"},
		fail: map[string]bool{"e": true}, unlinked: map[string]bool{"b": true},
	}
	report := connector.ImportReport{
		Succeeded: []string{"ok"},
		Failed: []connector.ImportError{
			{SourceID: "a", Code: "DUP", Message: "exists"}, {SourceID: "b", Code: "DUP"}, {SourceID: "c", Code: "DUP"},
			{SourceID: "d", Code: "DUP"}, {SourceID: "e", Code: "DUP"}, {SourceID: "x", Code: "OTHER", Message: "broken"},
		},
	}
	err := importprep.ResolveConflicts(ctx, conflictMapping(), target, &report, connector.ImportOptions{ConnectionID: "con"}, usersFile(t, "ok", "a", "b", "c", "d", "e", "x"))
	require.NoError(t, err)

	// what the handler saw: the user without credentials, and what the target has
	require.Len(t, *got, 5, "only the conflicts, not x (a different failure) or ok")
	first := (*got)[0]["item"].(map[string]any)
	require.NotContains(t, first["user"], "password", "no credentials")
	require.Equal(t, "existing "+(*got)[0]["key"].(string), first["existing"].(map[string]any)["name"])
	require.Equal(t, "t-"+(*got)[0]["key"].(string), first["target_id"])

	require.ElementsMatch(t, []string{"ok", "b", "c"}, report.Succeeded)
	require.Equal(t, []string{"b"}, report.Upserted)
	require.Equal(t, []string{"c"}, report.Merged)
	require.Equal(t, "t-b", report.TargetIDs["b"])
	require.ElementsMatch(t, []string{"b", "c"}, report.RequiresPasswordReset, "the follow-ups of the second pass are reported")
	require.Equal(t, []connector.ImportError{{SourceID: "a", Code: "DUP", Message: "already migrated"}}, report.Skipped, "skip, with the handler's reason")
	require.Equal(t, []connector.ImportError{
		{SourceID: "d", Code: "DUP"},
		{SourceID: "e", Code: "REQUEST_ERROR", Message: "update refused"},
		{SourceID: "x", Code: "OTHER", Message: "broken"},
		{SourceID: "b", Code: "LINK_FAILED"},
	}, report.Failed, "fail stays failed, a failed update replaces its conflict, other failures are untouched, an updated user's own are kept")
	require.Equal(t, []connector.PendingLink{{SourceID: "b", Provider: "google", Subject: "1"}}, report.PendingLinks)

	require.Len(t, target.imports, 2, "one pass for the upserts, one for the merges")
	require.True(t, target.imports[0].Upsert)
	require.False(t, target.imports[0].Merge)
	require.True(t, target.imports[1].Merge)
	require.Equal(t, "con", target.imports[0].ConnectionID, "the import's options carry over")
	require.Equal(t, [][]string{{"b"}, {"c", "e"}}, target.sent)
}

func TestResolveConflictsLeavesTheReportAloneWithoutAHandlerOrConflict(t *testing.T) {
	target := &updatingTarget{caps: connector.Capabilities{SupportsUpsert: true}}
	report := connector.ImportReport{Failed: []connector.ImportError{{SourceID: "a", Code: "DUP"}}}
	require.NoError(t, importprep.ResolveConflicts(context.Background(), mapping.Mapping{}, target, &report, connector.ImportOptions{}, usersFile(t, "a")))
	require.Len(t, report.Failed, 1)

	ctx, got := decider(t, nil)
	report = connector.ImportReport{Failed: []connector.ImportError{{SourceID: "x", Code: "OTHER"}}}
	require.NoError(t, importprep.ResolveConflicts(ctx, conflictMapping(), target, &report, connector.ImportOptions{}, usersFile(t, "x")))
	require.Empty(t, *got, "no conflict, no call")
}

func TestResolveConflictsRefusesWhatTheTargetCantDo(t *testing.T) {
	target := &updatingTarget{caps: connector.Capabilities{SupportsUpsert: true}, has: map[string]string{"a": "t-a"}}
	for action, want := range map[string]string{
		"merge":   "can't merge into an existing user",
		"explode": `unknown action "explode"`,
	} {
		ctx, _ := decider(t, map[string]map[string]any{"a": {"action": action}})
		report := connector.ImportReport{Failed: []connector.ImportError{{SourceID: "a", Code: "DUP"}}}
		err := importprep.ResolveConflicts(ctx, conflictMapping(), target, &report, connector.ImportOptions{}, usersFile(t, "a"))
		require.ErrorContains(t, err, want, action)
	}
	noUpsert := &updatingTarget{has: map[string]string{"a": "t-a"}}
	ctx, _ := decider(t, map[string]map[string]any{"a": {"action": "upsert"}})
	report := connector.ImportReport{Failed: []connector.ImportError{{SourceID: "a", Code: "DUP"}}}
	require.ErrorContains(t, importprep.ResolveConflicts(ctx, conflictMapping(), noUpsert, &report, connector.ImportOptions{}, usersFile(t, "a")), "can't update an existing user")
}

func TestResolveConflictsNeedsATargetThatShowsItsUsers(t *testing.T) {
	err := importprep.ResolveConflicts(context.Background(), conflictMapping(), readOnlyTarget{}, &connector.ImportReport{}, connector.ImportOptions{}, nil)
	require.ErrorContains(t, err, "can't tell a conflict or show the user it has")
}

func TestOnDuplicateSkipDoesntOverrideTheHandler(t *testing.T) {
	m := conflictMapping()
	m.Conflict = &mapping.Conflict{OnDuplicate: "skip"}
	report := connector.ImportReport{Failed: []connector.ImportError{{SourceID: "d", Code: "DUP"}}}
	importprep.Conflicts(m, &updatingTarget{}, &report)
	require.Len(t, report.Failed, 1, "the handler said fail: it stays failed")
	require.Empty(t, report.Skipped)
}

func TestMergeReadsTheMappingsConflictSection(t *testing.T) {
	require.True(t, importprep.Merge(mapping.Mapping{Conflict: &mapping.Conflict{OnDuplicate: "merge"}}))
	require.False(t, importprep.Merge(mapping.Mapping{Conflict: &mapping.Conflict{OnDuplicate: "upsert"}}))
	require.False(t, importprep.Merge(mapping.Mapping{}))
}
