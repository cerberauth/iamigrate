package hooks_test

import (
	"context"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/stretchr/testify/require"
)

type userResult struct {
	SourceID  string   `json:"source_id"`
	Outcome   string   `json:"outcome"`
	FollowUps []string `json:"follow_ups,omitempty"`
}

func TestEventAcceptsOneReferenceOrAList(t *testing.T) {
	cfg, err := hooks.Parse([]byte(`
version: 1
handlers:
  a: {webhook: {url: 'http://x', secret_env: X}}
  b: {webhook: {url: 'http://y', secret_env: X}}
events:
  job.done: {handler: a}
  import.after: [{handler: a}, {handler: b, on_failure: fail}]
`))
	require.NoError(t, err)
	require.Len(t, cfg.Events[hooks.JobDone], 1)
	require.Len(t, cfg.Events[hooks.ImportAfter], 2)
	require.Equal(t, hooks.Fail, cfg.Events[hooks.ImportAfter][1].OnFailure)
}

func TestParseRejectsBadReferenceLists(t *testing.T) {
	const handlers = "version: 1\nhandlers: {a: {webhook: {url: 'http://x', secret_env: X}}, b: {webhook: {url: 'http://y', secret_env: X}}}\n"
	for name, tc := range map[string]struct{ events, want string }{
		"empty list":          {"events: {job.done: []}", "an empty list"},
		"scalar":              {"events: {job.done: a}", "handler reference or a list"},
		"unknown key":         {"events: {job.done: {handler: a, handlr: b}}", "field handlr not found"},
		"unknown key in list": {"events: {job.done: [{handler: a, handlr: b}]}", "field handlr not found"},
		"decide with a list":  {"events: {validate.after: [{handler: a}, {handler: b}]}", "exactly one handler"},
		"listed twice":        {"events: {job.done: [{handler: a}, {handler: a}]}", `"a" is listed twice`},
		"unknown handler":     {"events: {job.done: [{handler: a}, {handler: nope}]}", `"nope" is not declared`},
		"filter on an event":  {"events: {job.done: {handler: a, filter: {outcome: failed}}}", "only for per-user events"},
		"filter on a field":   {"events: {import.user.result: {handler: a, filter: {email: x}}}", `no field "email"`},
		"filter w/o value":    {"events: {import.user.result: {handler: a, filter: {outcome: []}}}", "has no value"},
		"filter nested":       {"events: {import.user.result: {handler: a, filter: {outcome: [[x]]}}}", "scalars"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte(handlers + tc.events))
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestSingleReferenceKeepsItsEventIDAndResults(t *testing.T) {
	// the same ID whatever the handler is called, as before lists existed
	rc, srv := newReceiver(t, func(map[string]any) (int, string) { return 500, "" })
	d, results := dispatcher(t, `
version: 1
handlers: {anything: {webhook: {url: URL, secret_env: HOOK_SECRET, retries: 0}}}
events: {job.done: {handler: anything}}
`, srv.URL)
	_, err := d.Event(context.Background(), hooks.JobDone, nil)
	require.NoError(t, err)
	require.Equal(t, hooks.EventID("job1", "job.done", "importing", 0), rc.got[0]["event_id"])
	require.Len(t, *results, 1)
	require.Empty(t, (*results)[0].Handler)
}

const twoHandlers = `
version: 1
handlers:
  a: {webhook: {url: URL, secret_env: HOOK_SECRET, retries: 0}}
  b: {webhook: {url: URL2, secret_env: HOOK_SECRET, retries: 0}}
`

func twoReceivers(t *testing.T, events string, a, b func(map[string]any) (int, string)) (rca, rcb *receiver, d *hooks.Dispatcher, results *[]hooks.Result) {
	rca, sa := newReceiver(t, a)
	rcb, sb := newReceiver(t, b)
	// dispatcher replaces URL, so URL2 goes first
	d, results = dispatcher(t, strings.ReplaceAll(twoHandlers+events, "URL2", sb.URL), sa.URL)
	return rca, rcb, d, results
}

func TestNotifyCallsEveryHandlerWithItsOwnEventID(t *testing.T) {
	rca, rcb, d, _ := twoReceivers(t, "events: {job.done: [{handler: a}, {handler: b}]}\n", nil, nil)
	_, err := d.Event(context.Background(), hooks.JobDone, map[string]any{"x": 1})
	require.NoError(t, err)
	require.Equal(t, 1, rca.calls())
	require.Equal(t, 1, rcb.calls())
	require.NotEqual(t, rca.got[0]["event_id"], rcb.got[0]["event_id"])

	// and the same on every run, a resumed one's included
	rca2, _, d2, _ := twoReceivers(t, "events: {job.done: [{handler: a}, {handler: b}]}\n", nil, nil)
	_, err = d2.Event(context.Background(), hooks.JobDone, map[string]any{"x": 1})
	require.NoError(t, err)
	require.Equal(t, rca.got[0]["event_id"], rca2.got[0]["event_id"])
}

func TestNotifyHandlerFailuresAreIndependent(t *testing.T) {
	fail := func(map[string]any) (int, string) { return 500, "" }
	rca, rcb, d, results := twoReceivers(t, `
events:
  job.done: [{handler: a, on_failure: fail}, {handler: b}]
`, fail, nil)
	_, err := d.Event(context.Background(), hooks.JobDone, nil)
	require.ErrorContains(t, err, "hook job.done")
	require.Equal(t, 1, rca.calls())
	require.Equal(t, 1, rcb.calls(), "b is called although a failed")
	require.Len(t, *results, 1)
	require.Equal(t, "a", (*results)[0].Handler)
	require.Equal(t, hooks.Failed, (*results)[0].Outcome)

	// an ignored failure is recorded against its own handler and fails nothing
	_, _, d, results = twoReceivers(t, "events: {job.done: [{handler: a}, {handler: b}]}\n", fail, nil)
	_, err = d.Event(context.Background(), hooks.JobDone, nil)
	require.NoError(t, err)
	require.Len(t, *results, 1)
	require.Equal(t, "a", (*results)[0].Handler)
	require.Equal(t, hooks.Ignored, (*results)[0].Outcome)
}

func TestVetoNeedsEveryHandlerToAllow(t *testing.T) {
	deny := func(map[string]any) (int, string) { return 200, `{"allow": false, "reason": "nope"}` }
	rca, rcb, d, results := twoReceivers(t, "events: {import.before: [{handler: a}, {handler: b}]}\n", nil, deny)
	_, err := d.Event(context.Background(), hooks.ImportBefore, nil)
	var v *hooks.VetoError
	require.ErrorAs(t, err, &v)
	require.Equal(t, 1, rca.calls())
	require.Equal(t, 1, rcb.calls())
	require.Equal(t, "b", (*results)[0].Handler)

	// the first veto stops the others
	rca, rcb, d, _ = twoReceivers(t, "events: {import.before: [{handler: a}, {handler: b}]}\n", deny, nil)
	_, err = d.Event(context.Background(), hooks.ImportBefore, nil)
	require.ErrorAs(t, err, &v)
	require.Equal(t, 1, rca.calls())
	require.Zero(t, rcb.calls())

	// all allowing goes on
	_, _, d, _ = twoReceivers(t, "events: {import.before: [{handler: a}, {handler: b}]}\n", nil, nil)
	a, err := d.Event(context.Background(), hooks.ImportBefore, nil)
	require.NoError(t, err)
	require.True(t, a.Allow)
}

func TestFilterKeepsOnlyMatchingItemsAndNeverSendsAnEmptyBatch(t *testing.T) {
	rca, rcb, d, _ := twoReceivers(t, `
events:
  import.user.result:
    - {handler: a}
    - {handler: b, filter: {outcome: failed}}
`, nil, nil)
	items := []any{
		userResult{SourceID: "1", Outcome: "succeeded"},
		userResult{SourceID: "2", Outcome: "failed"},
		userResult{SourceID: "3", Outcome: "succeeded", FollowUps: []string{"password_reset"}},
	}
	require.NoError(t, d.Notify(context.Background(), hooks.ImportUserResult, items))
	require.Len(t, rca.got[0]["data"].(map[string]any)["items"], 3)
	got := rcb.got[0]["data"].(map[string]any)["items"].([]any)
	require.Len(t, got, 1)
	require.Equal(t, "2", got[0].(map[string]any)["source_id"])
	require.Equal(t, map[string]any{"index": float64(1), "size": float64(1)}, rcb.got[0]["batch"])

	// nothing matching, nothing sent
	rca, rcb, d, _ = twoReceivers(t, `
events:
  import.user.result:
    - {handler: a}
    - {handler: b, filter: {outcome: failed}}
`, nil, nil)
	require.NoError(t, d.Notify(context.Background(), hooks.ImportUserResult, items[:1]))
	require.Equal(t, 1, rca.calls())
	require.Zero(t, rcb.calls())
}

func TestFilterMatchesListsAndSeveralValues(t *testing.T) {
	_, rcb, d, _ := twoReceivers(t, `
events:
  import.user.result:
    - {handler: a, filter: {outcome: [succeeded, failed], follow_ups: password_reset}}
    - {handler: b, filter: {outcome: succeeded, follow_ups: [password_reset, reenrollment]}}
`, nil, nil)
	items := []any{
		userResult{SourceID: "1", Outcome: "succeeded"},
		userResult{SourceID: "2", Outcome: "succeeded", FollowUps: []string{"reenrollment", "x"}},
		userResult{SourceID: "3", Outcome: "failed", FollowUps: []string{"reenrollment"}},
	}
	require.NoError(t, d.Notify(context.Background(), hooks.ImportUserResult, items))
	got := rcb.got[0]["data"].(map[string]any)["items"].([]any)
	require.Len(t, got, 1)
	require.Equal(t, "2", got[0].(map[string]any)["source_id"])
}
