package hooks_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/stretchr/testify/require"
)

// memOutbox is an Outbox in memory, surviving the Dispatchers that use it
// like a job's record survives a crashed run.
type memOutbox struct {
	mu    sync.Mutex
	items []hooks.Pending
	// crashAfterAdd makes Add fail after keeping the call, as a crash
	// right after persisting it would.
	crashAfterAdd bool
}

func (o *memOutbox) Pending() []hooks.Pending {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]hooks.Pending(nil), o.items...)
}

func (o *memOutbox) Add(p hooks.Pending) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, q := range o.items {
		if q.Key() == p.Key() {
			return nil
		}
	}
	o.items = append(o.items, p)
	if o.crashAfterAdd {
		return errors.New("crashed")
	}
	return nil
}

func (o *memOutbox) Delivered(p hooks.Pending) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, q := range o.items {
		if q.Key() == p.Key() {
			o.items = append(o.items[:i:i], o.items[i+1:]...)
		}
	}
	return nil
}

func (o *memOutbox) Failed(p hooks.Pending, err error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	for i, q := range o.items {
		if q.Key() == p.Key() {
			o.items[i].Attempts++
			o.items[i].LastError = err.Error()
		}
	}
	return nil
}

const durableYAML = `
version: 1
handlers: {rx: {webhook: {url: URL, secret_env: HOOK_SECRET, retries: 0, batch_size: 2}}}
events:
  import.user.result: {handler: rx, delivery: durable}
  job.done: {handler: rx}
`

func down(map[string]any) (int, string) { return 500, "" }

func TestParseChecksDelivery(t *testing.T) {
	const h = "version: 1\nhandlers: {a: {webhook: {url: 'http://x', secret_env: X}}}\n"
	for name, tc := range map[string]struct{ events, want string }{
		"durable":      {"events: {job.done: {handler: a, delivery: durable}}", ""},
		"best effort":  {"events: {job.done: {handler: a, delivery: best_effort}}", ""},
		"veto":         {"events: {import.before: {handler: a, delivery: durable}}", "durable is for notify events, and import.before is a veto event"},
		"decide":       {"events: {validate.after: {handler: a, delivery: durable}}", "decide event"},
		"unknown mode": {"events: {job.done: {handler: a, delivery: sometimes}}", `delivery must be "best_effort" or "durable"`},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := hooks.Parse([]byte(h + tc.events))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestDurableNeedsAJob(t *testing.T) {
	d, _ := dispatcher(t, durableYAML, "http://unused.invalid")
	require.ErrorContains(t, d.CheckStandalone(), "events: import.user.result: delivery: durable needs a job")
	var nilD *hooks.Dispatcher
	require.NoError(t, nilD.CheckStandalone())
	other, _ := dispatcher(t, "version: 1\nhandlers: {rx: {webhook: {url: URL, secret_env: HOOK_SECRET}}}\nevents: {job.done: {handler: rx}}", "http://x")
	require.NoError(t, other.CheckStandalone())

	// fired without an outbox, it fails rather than silently dropping the event
	err := d.Notify(context.Background(), hooks.ImportUserResult, []any{"a"})
	require.ErrorContains(t, err, "durable needs a job")
}

func TestDurableCallIsKeptUntilTheHandlerAcceptsIt(t *testing.T) {
	rc, srv := newReceiver(t, nil)
	d, _ := dispatcher(t, durableYAML, srv.URL)
	box := &memOutbox{}
	d = d.WithOutbox(box)
	require.NoError(t, d.Notify(context.Background(), hooks.ImportUserResult, []any{"a", "b", "c"}))
	require.Equal(t, 2, rc.calls())
	require.Empty(t, box.Pending(), "accepted calls are removed")
}

func TestDurableCallSurvivesAHandlerThatIsDownAndIsRedeliveredWithTheSameID(t *testing.T) {
	var accept bool
	var mu sync.Mutex
	rc, srv := newReceiver(t, func(map[string]any) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		if accept {
			return 200, ""
		}
		return 500, ""
	})
	d, results := dispatcher(t, durableYAML, srv.URL)
	box := &memOutbox{}
	d = d.WithOutbox(box)

	// the handler is down: the step goes on, every batch is kept, and only
	// the first is tried, since the handler is known to be down
	require.NoError(t, d.Notify(context.Background(), hooks.ImportUserResult, []any{"a", "b", "c", "d", "e"}))
	require.Equal(t, 1, rc.calls())
	pending := box.Pending()
	require.Len(t, pending, 3)
	require.Equal(t, 1, pending[0].Attempts)
	require.Contains(t, pending[0].LastError, "500")
	require.Len(t, *results, 1)
	require.Equal(t, hooks.Undelivered, (*results)[0].Outcome)
	firstID := pending[0].EventID

	// back up: Deliver sends them in order, with the IDs they had
	mu.Lock()
	accept = true
	mu.Unlock()
	d2, _ := dispatcher(t, durableYAML, srv.URL)
	rep, err := d2.WithOutbox(box).Deliver(context.Background())
	require.NoError(t, err)
	require.Equal(t, hooks.DeliveryReport{Delivered: 3}, rep)
	require.Empty(t, box.Pending())
	require.Equal(t, firstID, rc.got[len(rc.got)-3]["event_id"])
	var order []any
	for _, env := range rc.got[len(rc.got)-3:] {
		order = append(order, env["batch"].(map[string]any)["index"])
	}
	require.Equal(t, []any{float64(1), float64(2), float64(3)}, order)
}

func TestDurableCallIsKeptWhenACrashFollowsPersistingIt(t *testing.T) {
	rc, srv := newReceiver(t, nil)
	d, _ := dispatcher(t, durableYAML, srv.URL)
	box := &memOutbox{crashAfterAdd: true}
	err := d.WithOutbox(box).Notify(context.Background(), hooks.ImportUserResult, []any{"a"})
	require.ErrorContains(t, err, "keeping the call to deliver")
	require.Zero(t, rc.calls(), "the crash came before the send")
	require.Len(t, box.Pending(), 1, "but the call was kept")

	box.crashAfterAdd = false
	d2, _ := dispatcher(t, durableYAML, srv.URL)
	rep, err := d2.WithOutbox(box).Deliver(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, rep.Delivered)
	require.Equal(t, 1, rc.calls())
}

func TestFiringAgainDoesNotQueueTheSameCallTwice(t *testing.T) {
	_, srv := newReceiver(t, down)
	box := &memOutbox{}
	for range 2 {
		d, _ := dispatcher(t, durableYAML, srv.URL)
		require.NoError(t, d.WithOutbox(box).Notify(context.Background(), hooks.ImportUserResult, []any{"a"}))
	}
	require.Len(t, box.Pending(), 1, "a resumed job fires its events again with the same IDs")
}

func TestDeliverKeepsWhatAHandlerRefusesAndItsLaterCalls(t *testing.T) {
	_, srv := newReceiver(t, down)
	box := &memOutbox{}
	d, _ := dispatcher(t, durableYAML, srv.URL)
	require.NoError(t, d.WithOutbox(box).Notify(context.Background(), hooks.ImportUserResult, []any{"a", "b", "c"}))
	require.Len(t, box.Pending(), 2)

	d2, _ := dispatcher(t, durableYAML, srv.URL)
	rep, err := d2.WithOutbox(box).Deliver(context.Background())
	require.NoError(t, err)
	require.Equal(t, hooks.DeliveryReport{Pending: 2}, rep)
	pending := box.Pending()
	require.Equal(t, 2, pending[0].Attempts)
	require.Zero(t, pending[1].Attempts, "the second wasn't tried: the first came first")
}

func TestDeliverKeepsCallsForAHandlerThatIsNoLongerDeclared(t *testing.T) {
	box := &memOutbox{}
	_, srv := newReceiver(t, down)
	d, _ := dispatcher(t, durableYAML, srv.URL)
	require.NoError(t, d.WithOutbox(box).Notify(context.Background(), hooks.ImportUserResult, []any{"a"}))

	other, _ := dispatcher(t, "version: 1\nhandlers: {other: {webhook: {url: URL, secret_env: HOOK_SECRET}}}\nevents: {job.done: {handler: other}}", srv.URL)
	rep, err := other.WithOutbox(box).Deliver(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, rep.Pending)
	require.Contains(t, box.Pending()[0].LastError, `handler "rx" is not declared`)
}

func TestBestEffortEventsDontUseTheOutbox(t *testing.T) {
	_, srv := newReceiver(t, down)
	d, results := dispatcher(t, durableYAML, srv.URL)
	box := &memOutbox{}
	_, err := d.WithOutbox(box).Event(context.Background(), hooks.JobDone, nil)
	require.NoError(t, err)
	require.Empty(t, box.Pending(), "a failed best-effort event is lost, as before")
	require.Equal(t, hooks.Ignored, (*results)[0].Outcome)
}
