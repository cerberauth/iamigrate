package notice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/iamigrate/pkg/httpx"
)

// Defaults of a Poster that doesn't set them.
const (
	DefaultTimeout = 10 * time.Second
	DefaultRetries = 3
)

// maxResponseBytes caps what is read of an answer.
const maxResponseBytes = 1 << 20

// Backoff spaces the retries of a Poster; tests shrink it.
var Backoff = struct{ Initial, Max time.Duration }{time.Second, 30 * time.Second}

// StatusError is a non-2xx answer.
type StatusError struct {
	StatusCode int
	Body       string
	retryAfter time.Duration
}

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("answered %d", e.StatusCode)
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// RetryAfter is the wait a Retry-After header asked for.
func (e *StatusError) RetryAfter() time.Duration { return e.retryAfter }

// Poster POSTs JSON to a chat service, retrying a 5xx, a 429 and a network
// error, and spacing its requests so a burst of events stays under the
// service's rate limit. Outbound HTTP goes through httpx.Transport.
type Poster struct {
	Client  *http.Client
	Timeout time.Duration
	Retries int
	// MinInterval is the least time between two requests; none when 0.
	MinInterval time.Duration

	mu   sync.Mutex
	last time.Time
}

// NewPoster returns a Poster with the defaults applied: timeout and retries
// of 0 mean DefaultTimeout and DefaultRetries (a negative retries, none).
func NewPoster(timeout time.Duration, retries int, minInterval time.Duration) *Poster {
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	if retries == 0 {
		retries = DefaultRetries
	}
	if retries < 0 {
		retries = 0
	}
	return &Poster{
		Client: &http.Client{
			Transport: httpx.NewTransport(nil, nil),
			// A redirect is a failure rather than followed: the message goes
			// to the URL the operator wrote, and only there.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		Timeout: timeout, Retries: retries, MinInterval: minInterval,
	}
}

// PostJSON POSTs body to u with the extra headers and returns the answer's
// body.
func (p *Poster) PostJSON(ctx context.Context, u string, headers map[string]string, body []byte) ([]byte, error) {
	var out []byte
	err := httpx.Retry(ctx, httpx.Backoff{Initial: Backoff.Initial, Max: Backoff.Max, Retries: p.Retries}, retryable, func() error {
		if err := p.pace(ctx); err != nil {
			return err
		}
		var err error
		out, err = p.post(ctx, u, headers, body)
		return err
	})
	return out, err
}

// pace waits until MinInterval has passed since the last request.
func (p *Poster) pace(ctx context.Context) error {
	if p.MinInterval <= 0 {
		return nil
	}
	p.mu.Lock()
	wait := p.MinInterval - time.Since(p.last)
	if wait < 0 {
		wait = 0
	}
	p.last = time.Now().Add(wait)
	p.mu.Unlock()
	if wait == 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

func (p *Poster) post(ctx context.Context, u string, headers map[string]string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, redactURL(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, redactURL(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		se := &StatusError{StatusCode: resp.StatusCode, Body: truncate(strings.TrimSpace(string(b)), 200)}
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			se.retryAfter = time.Duration(s) * time.Second
		}
		return nil, se
	}
	return b, nil
}

// redactURL drops the URL from a *url.Error: an incoming-webhook URL is
// itself the credential, and an error ends up in the job's record.
func redactURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

func retryable(err error) bool {
	var se *StatusError
	if errors.As(err, &se) {
		return se.StatusCode == http.StatusTooManyRequests || se.StatusCode >= 500
	}
	var netErr net.Error
	return errors.As(err, &netErr) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.DeadlineExceeded)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
