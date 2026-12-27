package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/cerberauth/iamigrate/pkg/storage"
)

// ParamPublish is the URI prefix (a path or a storage URI) a job uploads its
// reports and manifest under when it finishes or fails, as <prefix>/<job
// id>/. They are encrypted to the job's recipients (ParamEncrypt), if any.
const ParamPublish = "publish"

// IndexFile is the file listing what a job published, beside it.
const IndexFile = "index.json"

// The artifacts a job publishes if they sit next to its users file: the
// cleartext outputs that most need controlled delivery. They are published
// only encrypted.
var artifacts = []struct {
	name string
	role storage.Role
}{
	{"passwords.csv", storage.RolePasswords},
	{"answer-key.json", storage.RoleAnswerKey},
	{verifiersFile, storage.RoleVerifiers},
}

// Publication records where the files of a finished job went.
type Publication struct {
	// Location is the prefix holding them: <ParamPublish>/<job id>.
	Location string `json:"location"`
	// Files are the names published, as the index lists them.
	Files []string `json:"files,omitempty"`
	// Skipped are the artifacts not published, and why.
	Skipped []string `json:"skipped,omitempty"`
	// PublishedAt is when the last upload completed.
	PublishedAt time.Time `json:"published_at"`
	// Error is why the upload failed, if it did; the job's own outcome is
	// not changed by it.
	Error string `json:"error,omitempty"`
}

// jobDoc is job.json: how the job ended, with counts and no users.
type jobDoc struct {
	ID        string         `json:"id"`
	State     State          `json:"state"`
	FailedIn  State          `json:"failed_in,omitempty"`
	Error     string         `json:"error,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	Summary   map[string]any `json:"summary,omitempty"`
}

// indexEntry is one line of the index file.
type indexEntry struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Encrypted bool   `json:"encrypted"`
}

type index struct {
	JobID       string       `json:"job_id"`
	State       State        `json:"state"`
	PublishedAt time.Time    `json:"published_at"`
	Files       []indexEntry `json:"files"`
	Skipped     []string     `json:"skipped,omitempty"`
}

// published returns the base URI of the job's published files, "" for a job
// that doesn't publish.
func published(j *Job) string {
	prefix := j.Params[ParamPublish]
	if prefix == "" {
		return ""
	}
	return storage.Join(prefix, j.ID)
}

// publish uploads the reports of the finished job j under its publish prefix,
// and records where in j.Published. Uploading again overwrites the same
// objects, each visible only once complete. A failed upload is recorded, not
// returned: it doesn't change how the job ended.
func (r *Runner) publish(ctx context.Context, j *Job) {
	base := published(j)
	if base == "" {
		return
	}
	now := r.now()
	pub := &Publication{Location: base, PublishedAt: now}
	j.Published = pub
	ctx, err := jobCrypto(ctx, j)
	if err == nil {
		err = upload(ctx, j, base, pub, now)
	}
	if err != nil {
		pub.Error = err.Error()
	}
}

func upload(ctx context.Context, j *Job, base string, pub *Publication, now time.Time) error {
	encrypted := len(storage.CryptoFrom(ctx).Recipients) > 0
	idx := index{JobID: j.ID, State: j.State, PublishedAt: now}
	put := func(name string, role storage.Role, data []byte) error {
		w, err := storage.CreateAs(ctx, storage.Join(base, name), role)
		if err != nil {
			return err
		}
		defer w.Close()
		sum := storage.WithSHA256(w)
		if _, err := sum.Write(data); err != nil {
			return err
		}
		if err := sum.Commit(); err != nil {
			return err
		}
		idx.Files = append(idx.Files, indexEntry{Name: name, SHA256: sum.SHA256(), Encrypted: encrypted})
		return nil
	}
	putJSON := func(name string, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		return put(name, storage.RoleReport, b)
	}

	summaryDoc := jobDoc{
		ID: j.ID, State: j.State, FailedIn: j.FailedIn, Error: j.Error,
		CreatedAt: j.CreatedAt, UpdatedAt: j.UpdatedAt, Summary: summary(j),
	}
	files := []struct {
		name string
		v    any
		ok   bool
	}{
		{"job.json", summaryDoc, true},
		{"manifest.json", j.Manifest, j.Manifest != nil},
		{"validation.json", map[string]any{"problems": j.Problems, "warnings": j.Warnings}, len(j.Problems)+len(j.Warnings) > 0},
		{"report.json", j.Report, j.Report != nil},
		{"diff.json", j.Diff, j.Diff != nil},
	}
	for _, f := range files {
		if !f.ok {
			continue
		}
		if err := putJSON(f.name, f.v); err != nil {
			return fmt.Errorf("publishing %s: %w", f.name, err)
		}
	}

	// The cleartext outputs next to the users file go only encrypted.
	if users := j.Params[ParamUsers]; users != "" {
		for _, a := range artifacts {
			src := storage.Sibling(users, a.name)
			if ok, err := storage.Exists(ctx, src); err != nil || !ok {
				continue
			}
			if !encrypted {
				idx.Skipped = append(idx.Skipped, a.name+": only published encrypted, and the job has no --encrypt recipient")
				continue
			}
			data, err := storage.ReadFile(ctx, src)
			if err != nil {
				return fmt.Errorf("publishing %s: %w", a.name, err)
			}
			if err := put(a.name, a.role, data); err != nil {
				return fmt.Errorf("publishing %s: %w", a.name, err)
			}
		}
	}

	sort.Slice(idx.Files, func(a, b int) bool { return idx.Files[a].Name < idx.Files[b].Name })
	// The index only names the files: it is left in clear to be listed.
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	if err := storage.WriteFile(ctx, storage.Join(base, IndexFile), b); err != nil {
		return fmt.Errorf("publishing %s: %w", IndexFile, err)
	}
	for _, f := range idx.Files {
		pub.Files = append(pub.Files, f.Name)
	}
	pub.Files = append(pub.Files, IndexFile)
	pub.Skipped = idx.Skipped
	return nil
}

// errNoPublish is returned for a job that doesn't publish.
var errNoPublish = errors.New("jobs: the job has no publish prefix")

// Publish uploads the reports of the finished job id again, under the same
// names, overwriting what an earlier upload left, and records the result.
func (r *Runner) Publish(ctx context.Context, id string) (*Job, error) {
	lease, err := r.Store.Lock(id)
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	leased := *r
	leased.Store = leasedStore{Store: r.Store, lease: lease}
	j, err := leased.Store.Load(id)
	if err != nil {
		return nil, err
	}
	if published(j) == "" {
		return j, errNoPublish
	}
	if !j.State.Terminal() {
		return j, fmt.Errorf("jobs: job %s is still %s", id, j.State)
	}
	leased.publish(ctx, j)
	j.UpdatedAt = r.now()
	return j, leased.Store.Save(j)
}
