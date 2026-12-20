// Package secret resolves secret references: wherever iamigrate accepts a
// credential (a flag, an environment variable, a field of hooks.yaml), it also
// accepts a reference <scheme>://..., resolved when the credential is used.
// Each secret manager registers its scheme; none is assumed, and an unknown
// scheme is an error listing the registered ones.
//
// A value that doesn't look like a reference is a literal and is returned
// as it is. Resolved values are cached for the life of the process, and a
// caller that finds the credential rejected invalidates it, so the next use
// fetches it again: a rotated secret needs no restart. Values are never
// logged, and never stored: a job keeps the reference.
package secret

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Resolver fetches the value a reference names. It must not put the value in
// an error.
type Resolver func(ctx context.Context, ref string) (string, error)

// Lease is how long a dynamic secret (credentials a secret manager mints for
// the caller) lives, and how to extend it.
type Lease struct {
	// Expires is when the value stops working.
	Expires time.Time
	// Renew extends the lease and returns its new expiry. It is nil for a
	// lease that can't be renewed: the secret is fetched again instead.
	Renew func(ctx context.Context) (time.Time, error)
}

// LeasedResolver is a Resolver for a manager whose secrets can be dynamic: it
// also returns the lease of the value, nil for a static secret.
type LeasedResolver func(ctx context.Context, ref string) (string, *Lease, error)

// renewMargin is how long before a lease expires it is renewed.
const renewMargin = 30 * time.Second

type entry struct {
	value string
	lease *Lease

	// mu serializes the renewals of the lease: concurrent uses of a value
	// about to expire renew it once.
	mu sync.Mutex
}

var (
	mu        sync.RWMutex
	resolvers = map[string]LeasedResolver{}

	cacheMu sync.Mutex
	cache   = map[string]*entry{}
)

// Register makes r the resolver of references of scheme. It panics if the
// scheme is empty or already registered.
func Register(scheme string, r Resolver) {
	if r == nil {
		panic("secret: Register needs a scheme and a resolver")
	}
	RegisterLeased(scheme, func(ctx context.Context, ref string) (string, *Lease, error) {
		v, err := r(ctx, ref)
		return v, nil, err
	})
}

// RegisterLeased makes r the resolver of references of scheme, a manager of
// dynamic secrets: a cached value whose lease is about to expire is renewed,
// or fetched again when it can't be.
func RegisterLeased(scheme string, r LeasedResolver) {
	scheme = strings.ToLower(scheme)
	if scheme == "" || r == nil {
		panic("secret: Register needs a scheme and a resolver")
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := resolvers[scheme]; dup {
		panic("secret: scheme registered twice: " + scheme)
	}
	resolvers[scheme] = r
}

// Schemes returns the registered schemes, sorted.
func Schemes() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(resolvers))
	for s := range resolvers {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

var schemeRE = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+.-]*)://`)

// IsRef reports whether v has the shape of a reference, scheme://..., known
// scheme or not.
func IsRef(v string) bool { return schemeRE.MatchString(v) }

// scheme returns the lowercased scheme of v, "" if v is a literal.
func scheme(v string) string {
	m := schemeRE.FindStringSubmatch(v)
	if m == nil {
		return ""
	}
	return strings.ToLower(m[1])
}

// Resolve returns the credential v stands for: v itself if it is a literal,
// else the value its reference names, cached per process. A reference of an
// unregistered scheme is an error.
func Resolve(ctx context.Context, v string) (string, error) {
	return resolve(ctx, v, true)
}

// ResolveLenient is Resolve for values that are URLs themselves, such as a
// database DSN (postgres://...): only a reference of a registered scheme is
// resolved, anything else is a literal.
func ResolveLenient(ctx context.Context, v string) (string, error) {
	return resolve(ctx, v, false)
}

func resolve(ctx context.Context, v string, strict bool) (string, error) {
	s := scheme(v)
	if s == "" {
		return v, nil
	}
	mu.RLock()
	r, ok := resolvers[s]
	mu.RUnlock()
	if !ok {
		if !strict {
			return v, nil
		}
		return "", fmt.Errorf("unsupported secret reference scheme %q (registered: %s)", s, strings.Join(Schemes(), ", "))
	}
	cacheMu.Lock()
	e, hit := cache[v]
	cacheMu.Unlock()
	if hit && e.fresh(ctx) {
		return e.value, nil
	}
	val, lease, err := r(ctx, v)
	if err != nil {
		return "", fmt.Errorf("resolving secret reference %s: %w", Redact(v), err)
	}
	cacheMu.Lock()
	cache[v] = &entry{value: val, lease: lease}
	cacheMu.Unlock()
	return val, nil
}

// fresh reports whether the cached value can still be used: it has no lease,
// or its lease isn't about to expire, or renewing it worked.
func (e *entry) fresh(ctx context.Context) bool {
	if e.lease == nil {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if time.Until(e.lease.Expires) > renewMargin {
		return true
	}
	if e.lease.Renew == nil {
		return false
	}
	expires, err := e.lease.Renew(ctx)
	if err != nil || time.Until(expires) <= renewMargin {
		return false
	}
	e.lease.Expires = expires
	return true
}

// Invalidate forgets the cached value of ref, so the next Resolve fetches it
// again. It reports whether v is a reference, that is whether fetching it
// again can give another value: a literal credential can't be refreshed.
func Invalidate(v string) bool {
	if scheme(v) == "" {
		return false
	}
	cacheMu.Lock()
	delete(cache, v)
	cacheMu.Unlock()
	return true
}

// Redact returns ref without a query string or fragment, for messages: the
// path of a reference names a secret, never holds one.
func Redact(ref string) string {
	if i := strings.IndexAny(ref, "?#"); i >= 0 {
		return ref[:i]
	}
	return ref
}

// Rejected reports whether an HTTP status says a credential was refused.
func Rejected(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

// WithRetry runs use with the credential v stands for. If use fails with an
// error rejected reports as a refusal of the credential, and v is a
// reference, the value is fetched again and use runs once more, so a secret
// rotated while the process ran is picked up.
func WithRetry(ctx context.Context, v string, rejected func(error) bool, use func(value string) error) error {
	return WithRetryAll(ctx, []string{v}, rejected, func(vals []string) error { return use(vals[0]) })
}

// WithRetryAll is WithRetry for a request that needs several credentials, a
// username's password and a client's secret say: a refusal fetches all the
// references again.
func WithRetryAll(ctx context.Context, vs []string, rejected func(error) bool, use func(values []string) error) error {
	resolveAll := func() ([]string, error) {
		vals := make([]string, len(vs))
		for i, v := range vs {
			val, err := Resolve(ctx, v)
			if err != nil {
				return nil, err
			}
			vals[i] = val
		}
		return vals, nil
	}
	vals, err := resolveAll()
	if err != nil {
		return err
	}
	err = use(vals)
	if err == nil || !rejected(err) {
		return err
	}
	refreshable := false
	for _, v := range vs {
		if Invalidate(v) {
			refreshable = true
		}
	}
	if !refreshable {
		return err
	}
	if vals, err = resolveAll(); err != nil {
		return err
	}
	return use(vals)
}

// BearerTransport is an http.RoundTripper authorizing requests with the
// bearer token Credential stands for, a literal or a reference. When the
// service answers 401 and the credential is a reference, the token is fetched
// again and the request is sent once more, so a token rotated while the
// process ran is picked up. A request whose body can't be replayed is not
// retried.
type BearerTransport struct {
	// Base is the transport requests go through; http.DefaultTransport if nil.
	Base http.RoundTripper
	// Credential is the token, or a reference to it.
	Credential string
}

// RoundTrip implements http.RoundTripper.
func (t BearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	send := func(r *http.Request) (*http.Response, error) {
		tok, err := Resolve(r.Context(), t.Credential)
		if err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", "Bearer "+tok)
		return base.RoundTrip(r)
	}
	resp, err := send(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || !IsRef(t.Credential) {
		return resp, err
	}
	retry := req
	if req.Body != nil && req.Body != http.NoBody {
		if req.GetBody == nil {
			return resp, nil
		}
		body, err := req.GetBody()
		if err != nil {
			return resp, nil
		}
		retry = req.Clone(req.Context())
		retry.Body = body
	}
	if !Invalidate(t.Credential) {
		return resp, nil
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return send(retry)
}

func init() {
	Register("env", func(_ context.Context, ref string) (string, error) {
		name := strings.TrimPrefix(Redact(ref), "env://")
		v, ok := os.LookupEnv(name)
		if name == "" || !ok || v == "" {
			return "", fmt.Errorf("$%s is not set", name)
		}
		return v, nil
	})
	Register("file", func(_ context.Context, ref string) (string, error) {
		path := strings.TrimPrefix(Redact(ref), "file://")
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		v := strings.TrimRight(string(b), "\r\n")
		if v == "" {
			return "", fmt.Errorf("%s is empty", path)
		}
		return v, nil
	})
}

// SelectKey returns value, or, when key is set, that key of the JSON object
// value is: how a secret holding several credentials (#key in a reference)
// gives one. name identifies the secret in errors.
func SelectKey(value, key, name string) (string, error) {
	if key == "" {
		return value, nil
	}
	var fields map[string]any
	if err := json.Unmarshal([]byte(value), &fields); err != nil {
		return "", fmt.Errorf("%s is not a JSON object, so #%s selects nothing", name, key)
	}
	v, ok := fields[key]
	if !ok {
		return "", fmt.Errorf("%s has no key %q", name, key)
	}
	switch t := v.(type) {
	case string:
		return t, nil
	case nil:
		return "", fmt.Errorf("key %q of %s is null", key, name)
	default:
		b, _ := json.Marshal(t)
		return string(b), nil
	}
}
