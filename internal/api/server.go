// Package api exposes the jobs of package jobs over HTTP, for `iamigrate
// serve`, and the client `iamigrate --api-url` drives it with.
//
// The endpoints are thin wrappers over jobs.Runner, so a job behaves the
// same whether the CLI runs it in process or a server does:
//
//	GET  /                   the server's watchers, and how they are doing
//	POST /jobs               queue a job and start running it in the background
//	GET  /jobs/{id}          the job record
//	GET  /jobs/{id}/report   what the finished steps found
//	POST /jobs/{id}/retry    put a failed job back in a state and run it again
//
// Credentials are never part of a request. As with `iamigrate job`, the
// steps read them from the environment of the process that runs them, which
// here is the server.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/iamigrate/internal/jobs"
	"github.com/cerberauth/iamigrate/internal/watch"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/hooks"
)

// maxBodyBytes caps a request body; a job's params are a handful of strings.
const maxBodyBytes = 1 << 20

// CreateRequest is the body of POST /jobs.
type CreateRequest struct {
	// Params are the job's params, the same keys `iamigrate job create`
	// sets from its flags.
	Params map[string]string `json:"params"`
}

// RetryRequest is the optional body of POST /jobs/{id}/retry.
type RetryRequest struct {
	// From is the state to go back to: the one the job failed in if empty.
	From jobs.State `json:"from,omitempty"`
}

// Report is the body of GET /jobs/{id}/report: the results of the steps a
// job has finished, without the params and chunk checkpoints that make up
// the rest of its record.
type Report struct {
	ID       string     `json:"id"`
	State    jobs.State `json:"state"`
	Error    string     `json:"error,omitempty"`
	FailedIn jobs.State `json:"failed_in,omitempty"`

	Manifest *connector.Manifest     `json:"manifest,omitempty"`
	Problems []connector.Problem     `json:"problems,omitempty"`
	Warnings []connector.Problem     `json:"warnings,omitempty"`
	Import   *connector.ImportReport `json:"import,omitempty"`
	Verify   *connector.DiffReport   `json:"verify,omitempty"`
	Hooks    []hooks.Result          `json:"hooks,omitempty"`
	// Undelivered counts the durable hook calls still waiting for their
	// handler, per hook (see POST /jobs/{id}/deliver).
	Undelivered map[string]int `json:"undelivered,omitempty"`
	// Published is where the job's reports were uploaded, for a job created
	// with a publish prefix.
	Published *jobs.Publication `json:"published,omitempty"`
}

// DeliverResponse is the body of POST /jobs/{id}/deliver.
type DeliverResponse struct {
	Delivered int `json:"delivered"`
	Pending   int `json:"pending"`
}

// Info is the body of GET /.
type Info struct {
	// Watchers are the watchers starting jobs from new objects (serve
	// --watch), with the last error each hit.
	Watchers []watch.Status `json:"watchers"`
}

// ErrorResponse is the body of every error response.
type ErrorResponse struct {
	Error string `json:"error"`
}

// Options configures a Server.
type Options struct {
	// Validate, if set, checks a new job's params before it is queued, so a
	// mistake is a 400 instead of a job that fails. Its error is returned
	// to the client.
	Validate func(params map[string]string) error

	// Token, if set, is the bearer token every request must carry.
	Token string

	// Watchers, if set, returns the status of the server's watchers, for
	// GET /.
	Watchers func() []watch.Status

	// Logger receives the errors a background run ends with; slog's default
	// if nil.
	Logger *slog.Logger

	// OnFinished, if set, is called with each job a background run took to
	// a final state, whoever started it.
	OnFinished func(*jobs.Job)
}

// Server serves jobs over HTTP and runs them in the background.
type Server struct {
	runner *jobs.Runner
	opts   Options
	log    *slog.Logger

	// ctx is what background runs are bound to: cancelling it interrupts
	// them, leaving their jobs in the state they were in, to be resumed.
	ctx context.Context
	wg  sync.WaitGroup

	// running are the jobs this server is running, not to start twice.
	mu      sync.Mutex
	running map[string]bool
}

// New returns a Server driving jobs with runner. Background runs stop when
// ctx is cancelled.
func New(ctx context.Context, runner *jobs.Runner, opts Options) *Server {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Server{runner: runner, opts: opts, log: log, ctx: ctx, running: map[string]bool{}}
}

// Running returns how many jobs this server is running now.
func (s *Server) Running() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.running)
}

// Wait blocks until the background runs have returned, which they do soon
// after the context given to New is cancelled.
func (s *Server) Wait() { s.wg.Wait() }

// Resume starts running every job found unfinished in the store, the ones a
// crash or a restart of the server interrupted, and returns how many it
// started. A job another process (another replica of the server) is running
// is left to it.
func (s *Server) Resume() (int, error) {
	ids, err := s.runner.Store.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		j, err := s.runner.Store.Load(id)
		if err != nil {
			s.log.Error("job not resumed", "job", id, "error", err)
			continue
		}
		if !j.State.Terminal() && s.Start(id) {
			n++
		}
	}
	return n, nil
}

// Rescan calls Resume every interval until the context given to New is
// cancelled, so jobs queued by another replica, or left by one that
// crashed once their lease expires, are picked up.
func (s *Server) Rescan(interval time.Duration) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
			if _, err := s.Resume(); err != nil {
				s.log.Error("listing jobs to resume", "error", err)
			}
		}
	}()
}

// Handler returns the HTTP handler of the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.info)
	mux.HandleFunc("POST /jobs", s.create)
	mux.HandleFunc("GET /jobs/{id}", s.get)
	mux.HandleFunc("GET /jobs/{id}/report", s.report)
	mux.HandleFunc("POST /jobs/{id}/retry", s.retry)
	mux.HandleFunc("POST /jobs/{id}/deliver", s.deliver)
	return s.authenticate(mux)
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	if s.opts.Token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.opts.Token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, http.StatusUnauthorized, errors.New("missing or invalid bearer token"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	info := Info{Watchers: []watch.Status{}}
	if s.opts.Watchers != nil {
		info.Watchers = s.opts.Watchers()
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) create(w http.ResponseWriter, r *http.Request) {
	var req CreateRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if s.opts.Validate != nil {
		if err := s.opts.Validate(req.Params); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	j, err := s.runner.Create(req.Params)
	if err != nil {
		s.fail(w, err)
		return
	}

	s.Start(j.ID)

	w.Header().Set("Location", "/jobs/"+j.ID)
	writeJSON(w, http.StatusAccepted, view(j))
}

// Start runs the job id in the background, unless this server already
// is, and reports whether it started it. Not to be called once Wait is.
func (s *Server) Start(id string) bool {
	s.mu.Lock()
	if s.running[id] {
		s.mu.Unlock()
		return false
	}
	s.running[id] = true
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.running, id)
			s.mu.Unlock()
		}()
		// A step's failure is the job's outcome, recorded on it; what Run
		// returns is only that it couldn't carry on.
		j, err := s.runner.Run(s.ctx, id)
		if err == nil && j != nil && j.State.Terminal() && s.opts.OnFinished != nil {
			s.opts.OnFinished(j)
		}
		switch {
		case err == nil || s.ctx.Err() != nil:
		case errors.Is(err, jobs.ErrLocked):
			s.log.Debug("job run by another process", "job", id)
		case errors.Is(err, jobs.ErrLeaseLost):
			s.log.Warn("job taken over by another process", "job", id)
		default:
			s.log.Error("job run failed", "job", id, "error", err)
		}
	}()
	return true
}

func (s *Server) retry(w http.ResponseWriter, r *http.Request) {
	var req RetryRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	// The body is optional.
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	j, err := s.runner.Retry(r.PathValue("id"), req.From)
	if err != nil {
		s.fail(w, err)
		return
	}
	s.Start(j.ID)
	writeJSON(w, http.StatusAccepted, view(j))
}

// deliver redelivers the durable hook calls a job has waiting.
func (s *Server) deliver(w http.ResponseWriter, r *http.Request) {
	rep, err := s.runner.Deliver(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, DeliverResponse{Delivered: rep.Delivered, Pending: rep.Pending})
}

// view returns j as the API shows it: the durable hook calls waiting are
// listed, but without the envelopes, which can hold the users of a batch.
func view(j *jobs.Job) *jobs.Job {
	if len(j.Outbox) == 0 {
		return j
	}
	c := *j
	c.Outbox = make([]hooks.Pending, len(j.Outbox))
	for i, p := range j.Outbox {
		p.Envelope = nil
		c.Outbox[i] = p
	}
	return &c
}

func (s *Server) get(w http.ResponseWriter, r *http.Request) {
	j, err := s.runner.Store.Load(r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view(j))
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	j, err := s.runner.Store.Load(r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if !j.State.Terminal() {
		writeError(w, http.StatusConflict, errors.New("job "+j.ID+" is still "+string(j.State)))
		return
	}
	writeJSON(w, http.StatusOK, NewReport(j))
}

// NewReport returns the report of j.
func NewReport(j *jobs.Job) Report {
	return Report{
		ID: j.ID, State: j.State, Error: j.Error, FailedIn: j.FailedIn,
		Manifest: j.Manifest, Problems: j.Problems, Warnings: j.Warnings, Import: j.Report, Verify: j.Diff,
		Hooks: j.Hooks, Undelivered: j.Undelivered(), Published: j.Published,
	}
}

// fail answers with the status err calls for.
func (s *Server) fail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, jobs.ErrNotFound), errors.Is(err, jobs.ErrInvalidID):
		writeError(w, http.StatusNotFound, err)
	case errors.Is(err, jobs.ErrNotFailed), errors.Is(err, jobs.ErrLocked):
		writeError(w, http.StatusConflict, err)
	case errors.As(err, new(*jobs.TransitionError)):
		writeError(w, http.StatusBadRequest, err)
	default:
		s.log.Error("request failed", "error", err)
		writeError(w, http.StatusInternalServerError, errors.New("internal error"))
	}
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, ErrorResponse{Error: err.Error()})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
