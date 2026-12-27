package auth0

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/httpx"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/progress"
)

// chunkMaxBytes is Auth0's per-file limit for a bulk user import job.
const chunkMaxBytes = 500 * 1024

// chunkMaxUsers is a safety net alongside chunkMaxBytes: roughly the count
// Auth0 documents as fitting in 500KB for users with under 10 metadata
// fields each.
const chunkMaxUsers = 1000

// pollInterval and pollMaxInterval bound the backoff used while waiting
// for a bulk import job to finish. Variables (not consts) so tests can
// shrink them.
var (
	pollInterval    = 2 * time.Second
	pollMaxInterval = 30 * time.Second
)

// userRoleInfo carries just enough of a CMF user record to drive the
// second, per-call organizations/roles/memberships phase, buffered in
// memory during the bulk import pass so that phase doesn't need to
// re-read the (potentially gzipped, multi-GB) CMF stream a second time.
type userRoleInfo struct {
	SourceID    string
	GlobalRoles []string
	Memberships []cmf.Membership
}

// maxConcurrentJobs is how many bulk import jobs iamigrate runs at once.
// Auth0 allows two per tenant, and a third submission is rejected with a
// 429, so this takes the whole allowance: don't run another import job
// against the same tenant meanwhile.
const maxConcurrentJobs = 2

// RunBulkImport streams users from r, chunks them to Auth0's 500KB job
// limit, submits and polls the chunks (up to maxConcurrentJobs jobs at a
// time), and merges the per-user results into one ImportReport, in chunk
// order. allowUpsert controls whether Import intends to
// call this again later for the same users (opts.Upsert); when true, the
// hash translator always prefers custom_password_hash so a future run can
// correct a bad translation.
//
// It also returns per-user global_roles/memberships for every user with
// either set, for the caller to feed into the organizations/roles phase.
//
// If a job can't be run to completion, no further chunk is submitted, jobs
// already running are waited for, and the report covers every chunk that
// finished.
func RunBulkImport(ctx context.Context, client *Client, r *cmf.Reader, connectionID string, allowUpsert bool) (connector.ImportReport, []userRoleInfo, error) {
	report, roleInfos, links, err := runBulkImport(ctx, client, importprep.NewReader(ctx, r, nil), connectionID, allowUpsert)
	foldLinked(&report, links)
	return report, roleInfos, err
}

// runBulkImport is RunBulkImport over users read with their target fields.
func runBulkImport(ctx context.Context, client *Client, r *importprep.Reader, connectionID string, allowUpsert bool) (connector.ImportReport, []userRoleInfo, []link, error) {
	var report connector.ImportReport
	runner := newJobRunner(ctx, client, connectionID, allowUpsert)
	roleInfos, links, readErr := streamChunks(ctx, r, allowUpsert, &report, runner.submit)
	jobsReport, jobErr := runner.wait()
	mergeReport(&report, jobsReport)
	report.Skipped = append(report.Skipped, r.Skipped()...)
	progress.FromContext(ctx).Status("")
	if jobErr != nil {
		return report, roleInfos, links, jobErr
	}
	return report, roleInfos, links, readErr
}

// streamChunks translates the users from r into import records and hands
// each full chunk, with the source ID of every record, to submit. Users that
// can't be translated, and the follow-ups they need, go straight into report.
func streamChunks(ctx context.Context, r *importprep.Reader, allowUpsert bool, report *connector.ImportReport, submit func(chunk []map[string]any, sourceIDs, userIDs []string) error) ([]userRoleInfo, []link, error) {
	var roleInfos []userRoleInfo
	var links []link
	var chunk []map[string]any
	var chunkSources []string // source ID of each chunk record
	var chunkUserIDs []string // payload user_id of each chunk record
	chunkBytes := 2           // "[]"

	flush := func() error {
		if len(chunk) == 0 {
			return nil
		}
		if err := finalPayloads(ctx, r, chunk, chunkSources); err != nil {
			return err
		}
		if err := submit(chunk, chunkSources, chunkUserIDs); err != nil {
			return err
		}
		chunk, chunkSources, chunkUserIDs = nil, nil, nil
		chunkBytes = 2
		return nil
	}

	// add translates u into an import record and puts it in the current
	// chunk. A user that can't be translated goes straight into report.
	add := func(u cmf.User, fields []importprep.Field) (bool, error) {
		rec, flags, err := buildImportUser(u, allowUpsert)
		if err != nil {
			report.Failed = append(report.Failed, connector.ImportError{
				SourceID: u.SourceID, Code: "TRANSLATION_ERROR", Message: err.Error(),
			})
			return false, nil
		}
		applyFields(rec, fields)
		if flags.requiresPasswordReset {
			report.RequiresPasswordReset = append(report.RequiresPasswordReset, u.SourceID)
		}
		if flags.requiresReenrollment {
			report.RequiresReenrollment = append(report.RequiresReenrollment, u.SourceID)
		}
		if flags.requiresRecoveryCodeRegen {
			report.RequiresRecoveryCodeRegen = append(report.RequiresRecoveryCodeRegen, u.SourceID)
		}

		b, err := json.Marshal(rec)
		if err != nil {
			return false, fmt.Errorf("auth0: encoding user %s: %w", u.SourceID, err)
		}
		recBytes := len(b) + 1 // trailing comma/bracket

		if len(chunk) > 0 && (chunkBytes+recBytes > chunkMaxBytes || len(chunk) >= chunkMaxUsers) {
			if err := flush(); err != nil {
				return false, err
			}
		}
		chunk = append(chunk, rec)
		chunkSources = append(chunkSources, u.SourceID)
		chunkUserIDs = append(chunkUserIDs, importUserID(u.TargetID(Name)))
		chunkBytes += recBytes
		return true, nil
	}

	for {
		select {
		case <-ctx.Done():
			return roleInfos, links, ctx.Err()
		default:
		}

		u, fields, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		if err != nil {
			return roleInfos, links, err
		}

		if len(u.GlobalRoles) > 0 || len(u.Memberships) > 0 {
			roleInfos = append(roleInfos, userRoleInfo{
				SourceID:    u.SourceID,
				GlobalRoles: u.GlobalRoles,
				Memberships: u.Memberships,
			})
		}

		u, pending := withPendingLinks(u)
		added, err := add(u, fields)
		if err != nil {
			return roleInfos, links, err
		}
		if !added {
			continue
		}
		report.PendingLinks = append(report.PendingLinks, pending...)
		primary := importUserID(u.TargetID(Name))
		for _, l := range localLinks(u) {
			added, err := add(l, nil)
			if err != nil {
				return roleInfos, links, err
			}
			if added {
				links = append(links, link{sourceID: u.SourceID, key: l.SourceID, primary: primary, userID: l.TargetID(Name)})
			}
		}
	}

	if err := flush(); err != nil {
		return roleInfos, links, err
	}
	return roleInfos, links, nil
}

// chunkResult is what one import job produced. Each is written by the one
// goroutine running its job, and read only after jobRunner.wait.
type chunkResult struct {
	report connector.ImportReport
	err    error
}

// jobRunner runs chunks as Auth0 import jobs, at most maxConcurrentJobs at
// once.
type jobRunner struct {
	ctx          context.Context
	client       *Client
	connectionID string
	upsert       bool

	slots   chan struct{}
	wg      sync.WaitGroup
	results []*chunkResult // in chunk order; only appended to by submit

	failOnce sync.Once
	failed   chan struct{} // closed when a job fails
	err      error         // the first job error, set before failed is closed
}

func newJobRunner(ctx context.Context, client *Client, connectionID string, upsert bool) *jobRunner {
	return &jobRunner{
		ctx: ctx, client: client, connectionID: connectionID, upsert: upsert,
		slots:  make(chan struct{}, maxConcurrentJobs),
		failed: make(chan struct{}),
	}
}

// submit starts a job for chunk, first waiting for a free slot. It returns
// an error instead once a job has failed or ctx is done, so the caller stops
// reading input. It must not be called concurrently with itself or wait.
//
// If ctx carries a connector.ChunkStore, a chunk it holds as done is not
// submitted again, and one whose job was already created is waited for
// instead of being resubmitted.
func (j *jobRunner) submit(chunk []map[string]any, sourceIDs, userIDs []string) error {
	chunkNum := len(j.results) + 1

	body, err := json.Marshal(chunk)
	if err != nil {
		return fmt.Errorf("auth0: encoding chunk: %w", err)
	}
	sum := sha256.Sum256(body)
	cp := connector.ChunkCheckpoint{Index: chunkNum, Fingerprint: hex.EncodeToString(sum[:])}
	store := connector.ChunkStoreFromContext(j.ctx)
	if store != nil {
		if saved, ok := store.Chunk(chunkNum); ok {
			if saved.Fingerprint != cp.Fingerprint {
				return fmt.Errorf("auth0: chunk %d no longer matches its checkpoint: the input changed since the import started", chunkNum)
			}
			cp = saved
		}
	}
	if cp.Done {
		j.results = append(j.results, &chunkResult{report: cp.Report})
		progress.FromContext(j.ctx).Add(len(chunk))
		return chunkAfter(j.ctx, chunkNum, len(chunk), cp.Report)
	}

	select {
	case j.slots <- struct{}{}:
	case <-j.failed:
		return j.err
	case <-j.ctx.Done():
		return j.ctx.Err()
	}
	// A slot and a failure can both be ready, and select picks at random.
	select {
	case <-j.failed:
		<-j.slots
		return j.err
	default:
	}

	res := &chunkResult{}
	j.results = append(j.results, res)

	j.wg.Add(1)
	go func() {
		defer j.wg.Done()
		defer func() { <-j.slots }()
		res.report, res.err = submitAndPoll(j.ctx, j.client, j.connectionID, j.upsert, body, sourceIDs, userIDs, cp, store)
		if res.err != nil {
			j.failOnce.Do(func() {
				j.err = res.err
				close(j.failed)
			})
			return
		}
		progress.FromContext(j.ctx).Add(len(chunk))
	}()
	return nil
}

// wait blocks until every submitted job is done, then returns the merged
// report of those that finished and the first error of those that didn't.
func (j *jobRunner) wait() (connector.ImportReport, error) {
	j.wg.Wait()
	var report connector.ImportReport
	for _, res := range j.results {
		if res.err == nil {
			mergeReport(&report, res.report)
		}
	}
	select {
	case <-j.failed:
		return report, j.err
	default:
		return report, nil
	}
}

// DuplicatedUserCode is the job error code Auth0 reports for a user that
// already exists.
const DuplicatedUserCode = "DUPLICATED_USER"

// duplicatedUserMessage explains a DUPLICATED_USER error. Without upsert,
// Auth0 reports it for any user already in the connection. With upsert,
// existing connection users are updated, so the user can only be left over
// in Auth0's user store.
func duplicatedUserMessage(upsert bool) string {
	if !upsert {
		return "user already exists in this connection: re-run with --upsert to update it"
	}
	return "user exists in Auth0's user store but not this tenant/connection: " +
		"delete via the Connection Users endpoint and re-import"
}

// JobFailedCode is the code iamigrate reports for a user whose bulk import
// job ended as failed on Auth0's side without a per-user error.
const JobFailedCode = "JOB_FAILED"

// jobFailedMessage explains a JOB_FAILED user. The job may have imported
// some users before it failed, so re-running without upsert reports those
// as DUPLICATED_USER.
func jobFailedMessage(jobID string, upsert bool) string {
	msg := fmt.Sprintf("Auth0 import job %s failed before this user was confirmed imported: re-run the import", jobID)
	if !upsert {
		msg += " (with --upsert if the job may have imported it)"
	}
	return msg
}

func mergeReport(dst *connector.ImportReport, src connector.ImportReport) {
	dst.Succeeded = append(dst.Succeeded, src.Succeeded...)
	dst.Failed = append(dst.Failed, src.Failed...)
	for s, t := range src.TargetIDs {
		dst.SetTargetID(s, t)
	}
}

// submitAndPoll imports one chunk, whose JSON payload is body, and reports
// on it by source ID. sourceIDs[i] is the source ID of the chunk's i-th
// record, and userIDs[i] its user_id in the payload.
//
// cp is the chunk's checkpoint: with a JobID the job already exists, so it is
// waited for instead of being created. The checkpoint is saved to store, if
// any, once the job is created and again once it has finished.
func submitAndPoll(ctx context.Context, client *Client, connectionID string, upsert bool, body []byte, sourceIDs, userIDs []string, cp connector.ChunkCheckpoint, store connector.ChunkStore) (connector.ImportReport, error) {
	var report connector.ImportReport
	bar := progress.FromContext(ctx)
	chunkNum := cp.Index

	// Job errors name a user by its payload user_id.
	bySourceID := make(map[string]string, len(sourceIDs))
	for i, id := range sourceIDs {
		bySourceID[userIDs[i]] = id
	}

	jobID := cp.JobID
	if jobID == "" {
		bar.Status("chunk %d: uploading %d users", chunkNum, len(sourceIDs))
		var err error
		jobID, err = submitImportJob(ctx, client, connectionID, upsert, body)
		if err != nil {
			return report, err
		}
		cp.JobID = jobID
		if store != nil {
			if err := store.SaveChunk(cp); err != nil {
				return report, fmt.Errorf("auth0: saving checkpoint for chunk %d: %w", chunkNum, err)
			}
		}
	}

	bar.Status("chunk %d: Auth0 job %s running", chunkNum, jobID)

	status, err := pollJob(ctx, client, jobID)
	if err != nil {
		return report, err
	}

	jobErrors, err := fetchJobErrors(ctx, client, jobID)
	if err != nil {
		return report, err
	}

	failedIDs := map[string]bool{}
	for _, je := range jobErrors {
		// Auth0 may echo the user_id with or without its prefix.
		if id, ok := bySourceID[importUserID(je.SourceID)]; ok {
			je.SourceID = id
		}
		failedIDs[je.SourceID] = true
		if je.Code == DuplicatedUserCode {
			je.Message = duplicatedUserMessage(upsert)
		}
		report.Failed = append(report.Failed, je)
	}
	for i, id := range sourceIDs {
		if failedIDs[id] {
			continue
		}
		if status == "failed" {
			// A failed job (for example a timeout) says nothing about
			// users it had no per-user error for, so they can't be
			// counted as imported. Report them instead of aborting, so
			// the remaining chunks still run and the report lists
			// everything to re-run.
			report.Failed = append(report.Failed, connector.ImportError{
				SourceID: id, Code: JobFailedCode, Message: jobFailedMessage(jobID, upsert),
			})
			continue
		}
		report.Succeeded = append(report.Succeeded, id)
		report.SetTargetID(id, targetUserID(userIDs[i]))
	}

	if store != nil {
		// A failed job isn't final: it is forgotten rather than marked
		// done, so a resumed import submits the chunk again instead of
		// replaying its failure.
		if status == "failed" {
			cp.JobID = ""
		} else {
			cp.Done, cp.Report = true, report
		}
		if err := store.SaveChunk(cp); err != nil {
			return report, fmt.Errorf("auth0: saving checkpoint for chunk %d: %w", chunkNum, err)
		}
	}
	return report, chunkAfter(ctx, chunkNum, len(sourceIDs), report)
}

// chunkAfter fires import.chunk.after for a finished chunk. A chunk found
// done in its checkpoint fires it again, so a crash between the checkpoint
// and the event doesn't lose it; the event ID is the same both times.
func chunkAfter(ctx context.Context, index, size int, report connector.ImportReport) error {
	_, err := hooks.FromContext(ctx).EventAt(ctx, hooks.ImportChunkAfter, index, size, map[string]any{
		"chunk": index, "report": report,
	})
	return err
}

func submitImportJob(ctx context.Context, client *Client, connectionID string, upsert bool, usersJSON []byte) (string, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	fw, err := mw.CreateFormFile("users", "users.json")
	if err != nil {
		return "", err
	}
	if _, err := fw.Write(usersJSON); err != nil {
		return "", err
	}
	if err := mw.WriteField("connection_id", connectionID); err != nil {
		return "", err
	}
	if err := mw.WriteField("upsert", boolStr(upsert)); err != nil {
		return "", err
	}
	// One chunk is one job: without this, Auth0 emails every tenant
	// administrator once per chunk.
	if err := mw.WriteField("send_completion_email", "false"); err != nil {
		return "", err
	}
	if err := mw.Close(); err != nil {
		return "", err
	}
	payload := buf.Bytes()
	contentType := mw.FormDataContentType()

	// Only a 429 is retried: the job was definitely not created. After a
	// 5xx or a dropped connection it may have been, and resubmitting would
	// report every user as DUPLICATED_USER.
	var jobID string
	err = retryTransient(ctx, isRateLimited, func() error {
		var err error
		jobID, err = postImportJob(ctx, client, contentType, payload)
		return err
	})
	return jobID, err
}

func postImportJob(ctx context.Context, client *Client, contentType string, payload []byte) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, client.BaseURL+"/jobs/users-imports", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	if err := client.authorize(req); err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", contentType)

	resp, err := client.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("auth0: submitting import job: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 {
		return "", &APIError{StatusCode: resp.StatusCode, Body: string(respBody)}
	}

	var out struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return "", fmt.Errorf("auth0: decoding import job response: %w", err)
	}
	return out.ID, nil
}

// maxTransientRetries bounds retryTransient, so a job's status or errors
// are given up on after about a minute of failures rather than forever.
const maxTransientRetries = 5

// retryTransient runs fn, retrying with the poll backoff while retryable
// reports its error as temporary, so one dropped connection or rate-limit
// response doesn't abandon an import job that is still running on Auth0.
func retryTransient(ctx context.Context, retryable func(error) bool, fn func() error) error {
	return httpx.Retry(ctx, httpx.Backoff{Initial: pollInterval, Max: pollMaxInterval, Retries: maxTransientRetries}, retryable, fn)
}

func isRateLimited(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests
}

// isTransient reports whether err is worth retrying on an idempotent
// request: a 429, a 5xx, or a network failure.
func isTransient(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode >= 500
	}
	var netErr net.Error
	return errors.As(err, &netErr) || errors.Is(err, io.ErrUnexpectedEOF)
}

// jobState is the part of a Management API job iamigrate reads while
// waiting on it: its status, and for a finished export job the URL its
// result can be downloaded from.
type jobState struct {
	Status   string `json:"status"`
	Location string `json:"location"`
}

func pollJob(ctx context.Context, client *Client, jobID string) (string, error) {
	job, err := waitJob(ctx, client, jobID)
	return job.Status, err
}

// waitJob polls a job, backing off, until it leaves the pending and
// processing states.
func waitJob(ctx context.Context, client *Client, jobID string) (jobState, error) {
	interval := pollInterval
	for {
		var out jobState
		err := retryTransient(ctx, isTransient, func() error {
			_, err := client.doJSON(ctx, http.MethodGet, "/jobs/"+jobID, nil, &out)
			return err
		})
		if err != nil {
			return jobState{}, fmt.Errorf("auth0: polling job %s: %w", jobID, err)
		}
		if out.Status != "pending" && out.Status != "processing" {
			return out, nil
		}

		select {
		case <-ctx.Done():
			return jobState{}, ctx.Err()
		case <-time.After(interval):
		}
		interval *= 2
		if interval > pollMaxInterval {
			interval = pollMaxInterval
		}
	}
}

func fetchJobErrors(ctx context.Context, client *Client, jobID string) ([]connector.ImportError, error) {
	var raw []struct {
		User struct {
			UserID string `json:"user_id"`
		} `json:"user"`
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	err := retryTransient(ctx, isTransient, func() error {
		_, err := client.doJSON(ctx, http.MethodGet, "/jobs/"+jobID+"/errors", nil, &raw)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("auth0: fetching job errors for %s: %w", jobID, err)
	}

	var out []connector.ImportError
	for _, r := range raw {
		for _, e := range r.Errors {
			out = append(out, connector.ImportError{
				SourceID: r.User.UserID,
				Code:     e.Code,
				Message:  e.Message,
			})
		}
	}
	return out, nil
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// finalPayloads hands a chunk's records to import.payload, if configured,
// replacing them in place with what it answers. Chunks are sized before,
// so a replaced chunk still has to fit Auth0's limit.
func finalPayloads(ctx context.Context, r *importprep.Reader, chunk []map[string]any, sourceIDs []string) error {
	in := make([]any, len(chunk))
	for i, rec := range chunk {
		in[i] = rec
	}
	out, err := r.Payloads(ctx, sourceIDs, in)
	if err != nil {
		return err
	}
	replaced := false
	for i, p := range out {
		raw, ok := p.(json.RawMessage)
		if !ok {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(raw, &rec); err != nil {
			return fmt.Errorf("auth0: import.payload for %s: %w", sourceIDs[i], err)
		}
		chunk[i], replaced = rec, true
	}
	if replaced {
		b, err := json.Marshal(chunk)
		if err != nil {
			return err
		}
		if len(b) > chunkMaxBytes {
			return fmt.Errorf("auth0: a chunk is %d bytes once import.payload replaced its records, over Auth0's %d", len(b), chunkMaxBytes)
		}
	}
	return nil
}
