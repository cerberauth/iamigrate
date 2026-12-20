package jobs_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func publishSteps() jobs.Steps {
	return jobs.Steps{
		Export: func(_ context.Context, j *jobs.Job) error {
			j.Manifest = &connector.Manifest{RecordCount: 3, Files: map[string]string{"users.cmf.jsonl.gz": "abc"}}
			return nil
		},
		Import: func(_ context.Context, j *jobs.Job) error {
			j.Report = &connector.ImportReport{Succeeded: []string{"a", "b"}, Failed: []connector.ImportError{{SourceID: "c"}}}
			return nil
		},
		Verify: func(_ context.Context, j *jobs.Job) error {
			j.Diff = &connector.DiffReport{SourceCount: 3, TargetCount: 2, MissingInTarget: []string{"c"}}
			return nil
		},
	}
}

func readIndex(t *testing.T, dir string) (idx struct {
	JobID   string `json:"job_id"`
	State   string `json:"state"`
	Files   []struct{ Name, SHA256 string }
	Skipped []string
}) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, jobs.IndexFile))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &idx))
	return idx
}

func TestFinishedJobPublishesItsReportsUnderThePrefixAndJobID(t *testing.T) {
	prefix := t.TempDir()
	r, _ := newRunner(t, publishSteps())
	j, err := r.Create(map[string]string{jobs.ParamPublish: prefix})
	require.NoError(t, err)
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, jobs.Done, j.State)

	dir := filepath.Join(prefix, j.ID)
	require.NotNil(t, j.Published)
	assert.Equal(t, dir, j.Published.Location)
	assert.Empty(t, j.Published.Error)

	idx := readIndex(t, dir)
	assert.Equal(t, j.ID, idx.JobID)
	assert.Equal(t, "done", idx.State)
	var names []string
	for _, f := range idx.Files {
		names = append(names, f.Name)
		assert.Len(t, f.SHA256, 64)
	}
	assert.Equal(t, []string{"diff.json", "job.json", "manifest.json", "report.json"}, names)
	assert.Equal(t, []string{"diff.json", "job.json", "manifest.json", "report.json", "index.json"}, j.Published.Files)

	var report connector.ImportReport
	b, err := os.ReadFile(filepath.Join(dir, "report.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(b, &report))
	assert.Equal(t, []string{"a", "b"}, report.Succeeded)

	// It is recorded with the job.
	stored, err := r.Store.Load(j.ID)
	require.NoError(t, err)
	assert.Equal(t, dir, stored.Published.Location)
}

func TestFailedJobPublishesToo(t *testing.T) {
	prefix := t.TempDir()
	steps := publishSteps()
	steps.Import = func(context.Context, *jobs.Job) error { return errors.New("target down") }
	r, _ := newRunner(t, steps)
	j, err := r.Create(map[string]string{jobs.ParamPublish: prefix})
	require.NoError(t, err)
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	require.Equal(t, jobs.Failed, j.State)

	idx := readIndex(t, filepath.Join(prefix, j.ID))
	assert.Equal(t, "failed", idx.State)
	b, err := os.ReadFile(filepath.Join(prefix, j.ID, "job.json"))
	require.NoError(t, err)
	assert.Contains(t, string(b), "target down")
}

func TestPublishedLocationIsInTheFinalEvent(t *testing.T) {
	var got []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var env map[string]any
		_ = json.Unmarshal(b, &env)
		got = append(got, env)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("PUBLISH_SECRET", "s")
	hf := hooksFile(t, `
version: 1
handlers: {rx: {webhook: {url: `+srv.URL+`, secret_env: PUBLISH_SECRET}}}
events:
  job.done: {handler: rx}
`)
	prefix := t.TempDir()
	r, _ := newRunner(t, publishSteps())
	r.Hooks = hf
	j, err := r.Create(map[string]string{jobs.ParamPublish: prefix})
	require.NoError(t, err)
	_, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)

	require.Len(t, got, 1)
	pub := got[0]["data"].(map[string]any)["published"].(map[string]any)
	assert.Equal(t, filepath.Join(prefix, j.ID), pub["location"])
}

func TestReportsAreEncryptedToTheJobsRecipients(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	prefix := t.TempDir()
	r, _ := newRunner(t, publishSteps())
	j, err := r.Create(map[string]string{jobs.ParamPublish: prefix, jobs.ParamEncrypt: "age:" + id.Recipient().String()})
	require.NoError(t, err)
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)

	dir := filepath.Join(prefix, j.ID)
	raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "Succeeded")
	assert.Contains(t, string(raw), "age-encryption.org")

	ctx := storage.WithCrypto(context.Background(), storage.Crypto{Identities: []age.Identity{id}})
	b, err := storage.ReadFile(ctx, filepath.Join(dir, "report.json"))
	require.NoError(t, err)
	assert.Contains(t, string(b), "c")

	// The index only names the files, and is left readable.
	idx := readIndex(t, dir)
	assert.NotEmpty(t, idx.Files)
}

func TestPasswordFilesArePublishedOnlyEncrypted(t *testing.T) {
	work := t.TempDir()
	users := filepath.Join(work, "users.cmf.jsonl.gz")
	require.NoError(t, os.WriteFile(filepath.Join(work, "passwords.csv"), []byte("source_id,password\nu1,hunter2\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(work, "answer-key.json"), []byte(`{"entries":[]}`), 0o600))

	// Without a recipient, they are left out, and the index says so.
	prefix := t.TempDir()
	r, _ := newRunner(t, publishSteps())
	j, err := r.Create(map[string]string{jobs.ParamPublish: prefix, jobs.ParamUsers: users})
	require.NoError(t, err)
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	dir := filepath.Join(prefix, j.ID)
	assert.NoFileExists(t, filepath.Join(dir, "passwords.csv"))
	assert.NoFileExists(t, filepath.Join(dir, "answer-key.json"))
	idx := readIndex(t, dir)
	assert.Len(t, idx.Skipped, 2)
	assert.Contains(t, idx.Skipped[0], "only published encrypted")
	assert.Equal(t, idx.Skipped, j.Published.Skipped)

	// With one, they are published, encrypted.
	id, err := age.GenerateX25519Identity()
	require.NoError(t, err)
	prefix = t.TempDir()
	r, _ = newRunner(t, publishSteps())
	j, err = r.Create(map[string]string{jobs.ParamPublish: prefix, jobs.ParamUsers: users, jobs.ParamEncrypt: "age:" + id.Recipient().String()})
	require.NoError(t, err)
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(prefix, j.ID, "passwords.csv"))
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "hunter2")
	got, err := storage.ReadFile(storage.WithCrypto(context.Background(), storage.Crypto{Identities: []age.Identity{id}}), filepath.Join(prefix, j.ID, "passwords.csv"))
	require.NoError(t, err)
	assert.Contains(t, string(got), "hunter2")
}

func TestRunningAFinishedJobAgainOverwritesTheSameObjects(t *testing.T) {
	prefix := t.TempDir()
	r, _ := newRunner(t, publishSteps())
	j, err := r.Create(map[string]string{jobs.ParamPublish: prefix})
	require.NoError(t, err)
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	dir := filepath.Join(prefix, j.ID)
	before, _ := os.ReadDir(dir)
	first := j.Published.PublishedAt

	// Something an earlier upload left is replaced.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "report.json"), []byte("stale"), 0o600))
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	after, _ := os.ReadDir(dir)
	assert.Len(t, after, len(before), "the same objects, no new ones")
	b, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	assert.NotEqual(t, "stale", string(b))
	assert.True(t, j.Published.PublishedAt.After(first) || j.Published.PublishedAt.Equal(first))
}

func TestAFailedUploadIsRecordedAndDoesNotChangeTheOutcome(t *testing.T) {
	// A file where the prefix directory should be.
	blocker := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(blocker, nil, 0o600))
	r, _ := newRunner(t, publishSteps())
	j, err := r.Create(map[string]string{jobs.ParamPublish: filepath.Join(blocker, "sub")})
	require.NoError(t, err)
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	assert.Equal(t, jobs.Done, j.State)
	require.NotNil(t, j.Published)
	assert.NotEmpty(t, j.Published.Error)
}

func TestJobsWithoutAPrefixPublishNothing(t *testing.T) {
	r, _ := newRunner(t, publishSteps())
	j, err := r.Create(nil)
	require.NoError(t, err)
	j, err = r.Run(context.Background(), j.ID)
	require.NoError(t, err)
	assert.Nil(t, j.Published)
}
