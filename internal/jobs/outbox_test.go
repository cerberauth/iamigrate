package jobs_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/stretchr/testify/require"
)

// flakyReceiver is a webhook endpoint that is down until up is set.
type flakyReceiver struct {
	mu   sync.Mutex
	up   bool
	seen []string // event IDs of the calls accepted
	hits int
}

func (f *flakyReceiver) setUp() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.up = true
}

func (f *flakyReceiver) accepted() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.seen...)
}

func newFlaky(t *testing.T) (*flakyReceiver, string) {
	f := &flakyReceiver{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env struct {
			EventID string `json:"event_id"`
		}
		_ = json.Unmarshal(body, &env)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.hits++
		if !f.up {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		f.seen = append(f.seen, env.EventID)
	}))
	t.Cleanup(srv.Close)
	return f, srv.URL
}

func durableHooks(t *testing.T, url string) *hooks.Dispatcher {
	return durableOn(t, url, "job.done")
}

func durableOn(t *testing.T, url, event string) *hooks.Dispatcher {
	t.Setenv("DURABLE_SECRET", "s")
	return hooksFile(t, `
version: 1
handlers: {audit: {webhook: {url: `+url+`, secret_env: DURABLE_SECRET, retries: 0}}}
events:
  `+event+`: {handler: audit, delivery: durable}
`)
}

func TestJobFinishesWithDurableCallsPendingAndDeliversThemLater(t *testing.T) {
	rx, url := newFlaky(t)
	r, store := newRunner(t, jobs.Steps{})
	r.Hooks = durableHooks(t, url)
	j, err := r.Create(nil)
	require.NoError(t, err)

	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, jobs.Done, j.State, "an undelivered call is not a failure")
	require.Equal(t, map[string]int{"job.done": 1}, j.Undelivered())

	stored, err := store.Load(j.ID)
	require.NoError(t, err)
	require.Len(t, stored.Outbox, 1, "it is on the stored job")
	require.NotNil(t, stored.Outbox[0].Envelope)
	require.Equal(t, "audit", stored.Outbox[0].Handler)
	pendingID := stored.Outbox[0].EventID
	var undelivered int
	for _, h := range stored.Hooks {
		if h.Outcome == hooks.Undelivered {
			undelivered++
		}
	}
	require.Equal(t, 1, undelivered)

	// still down: nothing delivered, the call stays
	rep, err := r.Deliver(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, hooks.DeliveryReport{Pending: 1}, rep)

	rx.setUp()
	rep, err = r.Deliver(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, hooks.DeliveryReport{Delivered: 1}, rep)
	require.Contains(t, rx.accepted(), pendingID, "redelivered with the event ID it had")
	stored, err = store.Load(j.ID)
	require.NoError(t, err)
	require.Empty(t, stored.Outbox)
}

func TestRunRedeliversPendingCallsOfAnInterruptedJobBeforeAnythingElse(t *testing.T) {
	rx, url := newFlaky(t)
	r, store := newRunner(t, jobs.Steps{})
	r.Hooks = durableHooks(t, url)
	j, err := r.Create(nil)
	require.NoError(t, err)
	// a first run, with the handler down, leaves a call waiting
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	require.Len(t, j.Outbox, 1)

	rx.setUp()
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err, "running a finished job redelivers what it has waiting")
	require.Empty(t, j.Outbox)
	stored, err := store.Load(j.ID)
	require.NoError(t, err)
	require.Empty(t, stored.Outbox)
	require.Len(t, rx.accepted(), 1)
}

func TestDeliverWithoutHooksKeepsTheCalls(t *testing.T) {
	_, url := newFlaky(t)
	r, _ := newRunner(t, jobs.Steps{})
	r.Hooks = durableHooks(t, url)
	j, err := r.Create(nil)
	require.NoError(t, err)
	_, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)

	r.Hooks = nil
	rep, err := r.Deliver(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, hooks.DeliveryReport{}, rep)
	stored, err := r.Store.Load(j.ID)
	require.NoError(t, err)
	require.Len(t, stored.Outbox, 1, "no hooks file, nothing lost")
}

func TestCrashBetweenPersistingAndSendingLosesNothing(t *testing.T) {
	rx, url := newFlaky(t)
	r, store := newRunner(t, jobs.Steps{})
	r.Hooks = durableOn(t, url, "state.exit")
	j, err := r.Create(nil)
	require.NoError(t, err)

	// the step is interrupted after the call was persisted: the first Save
	// that has the call in it cancels the run, before it is sent
	ctx, cancel := context.WithCancel(context.Background())
	r.Store = cancelOnOutbox{Store: store, cancel: cancel}
	_, err = r.Run(ctx, j.ID)
	require.Error(t, err)

	stored, err := store.Load(j.ID)
	require.NoError(t, err)
	require.Len(t, stored.Outbox, 1, "persisted before sent")
	require.Zero(t, len(rx.accepted()))

	rx.setUp()
	r.Store = store
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, jobs.Done, j.State)
	require.Empty(t, j.Outbox)
	require.Contains(t, rx.accepted(), stored.Outbox[0].EventID, "delivered with the same event ID after the restart")
}

// cancelOnOutbox cancels the run once a save holds a durable call.
type cancelOnOutbox struct {
	jobs.Store
	cancel context.CancelFunc
}

func (s cancelOnOutbox) Save(j *jobs.Job) error {
	err := s.Store.Save(j)
	if err == nil && len(j.Outbox) > 0 {
		s.cancel()
	}
	return err
}

func TestRetryFromAnEarlierStateDropsThePendingCallsOfTheStatesItGoesBackOver(t *testing.T) {
	r, _ := newRunner(t, jobs.Steps{})
	j, err := r.Create(nil)
	require.NoError(t, err)
	j.State, j.FailedIn, j.Error = jobs.Failed, jobs.Importing, "boom"
	j.Outbox = []hooks.Pending{
		{Handler: "audit", Hook: "state.exit", EventID: "a", State: string(jobs.Exporting)},
		{Handler: "audit", Hook: "import.after", EventID: "b", State: string(jobs.Importing)},
	}
	require.NoError(t, r.Store.Save(j))

	j, err = r.Retry(j.ID, jobs.Validating)
	require.NoError(t, err)
	require.Len(t, j.Outbox, 1)
	require.Equal(t, "a", j.Outbox[0].EventID)
}
