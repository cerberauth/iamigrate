package api_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/internal/api"
	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/stretchr/testify/require"
)

func TestDeliverEndpointRedeliversPendingCallsAndTheViewHidesTheirEnvelopes(t *testing.T) {
	var up atomic.Bool
	rx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(rx.Close)
	t.Setenv("API_DELIVER_SECRET", "s")
	cfg, err := hooks.Parse([]byte("version: 1\nhandlers: {audit: {webhook: {url: " + rx.URL + ", secret_env: API_DELIVER_SECRET, retries: 0}}}\nevents: {job.done: {handler: audit, delivery: durable}}\n"))
	require.NoError(t, err)
	d, err := hooks.New(cfg)
	require.NoError(t, err)

	c, runner := newTestServer(t, jobs.Steps{}, api.Options{})
	runner.Hooks = d

	j, err := c.Create(context.Background(), map[string]string{})
	require.NoError(t, err)
	j, err = c.Wait(context.Background(), j.ID, 5*time.Millisecond, nil)
	require.NoError(t, err)
	require.Equal(t, jobs.Done, j.State)

	require.Eventually(t, func() bool {
		got, err := c.Get(context.Background(), j.ID)
		return err == nil && len(got.Outbox) == 1
	}, 5*time.Second, 5*time.Millisecond)
	got, err := c.Get(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, "job.done", got.Outbox[0].Hook)
	require.Nil(t, got.Outbox[0].Envelope, "the API doesn't show what the envelope holds")
	stored, err := runner.Store.Load(j.ID)
	require.NoError(t, err)
	require.NotNil(t, stored.Outbox[0].Envelope, "the store keeps it")

	rep, err := c.Report(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, map[string]int{"job.done": 1}, rep.Undelivered)

	// the run that finished the job may still hold its lock for a moment
	deliver := func() *api.DeliverResponse {
		var res *api.DeliverResponse
		var err error
		require.Eventually(t, func() bool {
			res, err = c.Deliver(context.Background(), j.ID)
			var apiErr *api.Error
			return !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict
		}, 5*time.Second, time.Millisecond)
		require.NoError(t, err)
		return res
	}
	res := deliver()
	require.Equal(t, 1, res.Pending)

	up.Store(true)
	res = deliver()
	require.Equal(t, 1, res.Delivered)
	require.Zero(t, res.Pending)

	_, err = c.Deliver(context.Background(), "nope")
	requireStatus(t, err, http.StatusNotFound)
}
