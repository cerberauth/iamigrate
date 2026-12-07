package jobs_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/stretchr/testify/require"
)

func TestJobDoneAndFailedCarryACountsOnlySummary(t *testing.T) {
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var env map[string]any
		require.NoError(t, json.Unmarshal(b, &env))
		got = append(got, env)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("SUMMARY_SECRET", "s")
	hf := hooksFile(t, `
version: 1
handlers: {rx: {webhook: {url: `+srv.URL+`, secret_env: SUMMARY_SECRET}}}
events:
  job.done: {handler: rx}
  job.failed: {handler: rx}
`)
	steps := jobs.Steps{
		Export: func(_ context.Context, j *jobs.Job) error {
			j.Manifest = &connector.Manifest{RecordCount: 3}
			return nil
		},
		Import: func(_ context.Context, j *jobs.Job) error {
			j.Report = &connector.ImportReport{
				Succeeded: []string{"a", "b"}, Failed: []connector.ImportError{{SourceID: "c"}},
				RequiresPasswordReset: []string{"a", "b"},
			}
			return nil
		},
		Verify: func(_ context.Context, j *jobs.Job) error {
			j.Diff = &connector.DiffReport{SourceCount: 3, TargetCount: 2, MissingInTarget: []string{"c"}}
			return nil
		},
	}
	r, _ := newRunner(t, steps)
	r.Hooks = hf
	j, err := r.Create(nil)
	require.NoError(t, err)
	_, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)

	require.Len(t, got, 1)
	require.Equal(t, "job.done", got[0]["hook"])
	sum := got[0]["data"].(map[string]any)["summary"].(map[string]any)
	require.EqualValues(t, 3, sum["exported"])
	require.EqualValues(t, 2, sum["succeeded"])
	require.EqualValues(t, 1, sum["failed"])
	require.EqualValues(t, 2, sum["follow_ups"].(map[string]any)["password_reset"])
	require.EqualValues(t, 1, sum["verify"].(map[string]any)["missing"])
	require.Contains(t, sum, "duration_seconds")
	require.NotContains(t, got[0]["data"], "report", "no users, only counts")

	// a job that fails before any step has produced something has no summary beyond its duration
	got = nil
	r2, _ := newRunner(t, jobs.Steps{Export: func(context.Context, *jobs.Job) error { return io.ErrUnexpectedEOF }})
	r2.Hooks = hf
	j2, err := r2.Create(nil)
	require.NoError(t, err)
	_, err = r2.Run(context.Background(), j2.ID)
	require.NoError(t, err)
	require.Equal(t, "job.failed", got[0]["hook"])
	require.NotContains(t, got[0]["data"].(map[string]any)["summary"], "succeeded")
}
