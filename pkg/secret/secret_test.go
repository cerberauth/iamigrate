package secret_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/secret"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLiteralsPassThrough(t *testing.T) {
	for _, v := range []string{"", "plain", "has:colon", "a/b", "tok.en-1_2"} {
		got, err := secret.Resolve(context.Background(), v)
		require.NoError(t, err)
		assert.Equal(t, v, got)
	}
}

func TestUnknownSchemeListsTheRegisteredOnes(t *testing.T) {
	_, err := secret.Resolve(context.Background(), "nosuch://x/y")
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"nosuch"`)
	assert.Contains(t, err.Error(), "env")
	assert.Contains(t, err.Error(), "file")
}

func TestLenientLeavesURLsAlone(t *testing.T) {
	got, err := secret.ResolveLenient(context.Background(), "postgres://user:pw@host/db")
	require.NoError(t, err)
	assert.Equal(t, "postgres://user:pw@host/db", got)

	t.Setenv("IAMIGRATE_TEST_DSN", "postgres://resolved")
	got, err = secret.ResolveLenient(context.Background(), "env://IAMIGRATE_TEST_DSN")
	require.NoError(t, err)
	assert.Equal(t, "postgres://resolved", got)
}

func TestEnvAndFileReferences(t *testing.T) {
	ctx := context.Background()
	t.Setenv("IAMIGRATE_TEST_TOKEN", "tok-1")
	got, err := secret.Resolve(ctx, "env://IAMIGRATE_TEST_TOKEN")
	require.NoError(t, err)
	assert.Equal(t, "tok-1", got)

	_, err = secret.Resolve(ctx, "env://IAMIGRATE_TEST_UNSET")
	require.Error(t, err)

	p := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(p, []byte("from-file\n"), 0o600))
	got, err = secret.Resolve(ctx, "file://"+p)
	require.NoError(t, err)
	assert.Equal(t, "from-file", got)
}

func TestValuesAreCachedUntilInvalidated(t *testing.T) {
	ctx := context.Background()
	t.Setenv("IAMIGRATE_TEST_ROTATING", "v1")
	ref := "env://IAMIGRATE_TEST_ROTATING"
	got, _ := secret.Resolve(ctx, ref)
	assert.Equal(t, "v1", got)

	t.Setenv("IAMIGRATE_TEST_ROTATING", "v2")
	got, _ = secret.Resolve(ctx, ref)
	assert.Equal(t, "v1", got, "cached for the life of the process")

	assert.True(t, secret.Invalidate(ref))
	got, _ = secret.Resolve(ctx, ref)
	assert.Equal(t, "v2", got)

	assert.False(t, secret.Invalidate("literal"), "a literal can't be refreshed")
}

func TestWithRetryFetchesAgainAfterARejection(t *testing.T) {
	ctx := context.Background()
	t.Setenv("IAMIGRATE_TEST_RETRY", "old")
	ref := "env://IAMIGRATE_TEST_RETRY"
	errDenied := errors.New("denied")
	var seen []string
	err := secret.WithRetry(ctx, ref, func(err error) bool { return errors.Is(err, errDenied) }, func(v string) error {
		seen = append(seen, v)
		if v == "old" {
			t.Setenv("IAMIGRATE_TEST_RETRY", "new") // rotated meanwhile
			return errDenied
		}
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"old", "new"}, seen)

	// A literal is tried once.
	n := 0
	err = secret.WithRetry(ctx, "literal", func(error) bool { return true }, func(string) error { n++; return errDenied })
	require.ErrorIs(t, err, errDenied)
	assert.Equal(t, 1, n)

	// Another kind of failure isn't retried.
	n = 0
	err = secret.WithRetry(ctx, ref, func(error) bool { return false }, func(string) error { n++; return errors.New("boom") })
	require.Error(t, err)
	assert.Equal(t, 1, n)
}

func TestErrorsNameTheReferenceNotTheValue(t *testing.T) {
	_, err := secret.Resolve(context.Background(), "env://IAMIGRATE_TEST_UNSET?x=secretparam")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "secretparam")
}

func TestBearerTransportFetchesTheTokenAgainAfterA401(t *testing.T) {
	valid := "old"
	var seen, bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if r.Header.Get("Authorization") != "Bearer "+valid {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	t.Setenv("IAMIGRATE_TEST_BEARER", "old")
	c := &http.Client{Transport: secret.BearerTransport{Credential: "env://IAMIGRATE_TEST_BEARER"}}
	post := func() int {
		resp, err := c.Post(srv.URL, "text/plain", strings.NewReader("payload"))
		require.NoError(t, err)
		defer resp.Body.Close()
		return resp.StatusCode
	}
	require.Equal(t, http.StatusOK, post())

	// The secret is rotated: the cached token is refused, and replaced.
	valid = "new"
	t.Setenv("IAMIGRATE_TEST_BEARER", "new")
	require.Equal(t, http.StatusOK, post())
	assert.Equal(t, []string{"Bearer old", "Bearer old", "Bearer new"}, seen)
	assert.Equal(t, []string{"payload", "payload", "payload"}, bodies, "the body is sent again")
	assert.Equal(t, http.StatusOK, post(), "and the new token stays cached")
}

func TestBearerTransportDoesNotRetryALiteral(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	c := &http.Client{Transport: secret.BearerTransport{Credential: "literal"}}
	resp, err := c.Get(srv.URL)
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Equal(t, 1, calls)
}

func TestLeasedSecretsAreRenewedOrFetchedAgain(t *testing.T) {
	ctx := context.Background()
	fetches, renewals := 0, 0
	renewable := true
	secret.RegisterLeased("leasetest", func(_ context.Context, ref string) (string, *secret.Lease, error) {
		fetches++
		l := &secret.Lease{Expires: time.Now().Add(time.Hour)}
		if strings.HasSuffix(ref, "/short") {
			l.Expires = time.Now().Add(time.Second) // inside the renewal margin
		}
		if renewable {
			l.Renew = func(context.Context) (time.Time, error) {
				renewals++
				return time.Now().Add(time.Hour), nil
			}
		}
		return "creds-" + strconv.Itoa(fetches), l, nil
	})

	// A long lease is cached.
	v, _ := secret.Resolve(ctx, "leasetest://db/long")
	v2, _ := secret.Resolve(ctx, "leasetest://db/long")
	assert.Equal(t, v, v2)
	assert.Equal(t, 1, fetches)

	// A lease about to expire is renewed, not fetched again.
	v, _ = secret.Resolve(ctx, "leasetest://db/short")
	before := fetches
	v2, _ = secret.Resolve(ctx, "leasetest://db/short")
	assert.Equal(t, v, v2)
	assert.Equal(t, before, fetches)
	assert.Equal(t, 1, renewals)

	// One that can't be renewed is fetched again.
	renewable = false
	secret.Invalidate("leasetest://db/short")
	_, _ = secret.Resolve(ctx, "leasetest://db/short")
	before = fetches
	_, _ = secret.Resolve(ctx, "leasetest://db/short")
	assert.Equal(t, before+1, fetches)
}

// Concurrent uses of a leased secret about to expire renew it once, without
// racing on the cached lease.
func TestConcurrentResolvesRenewALeaseOnce(t *testing.T) {
	var renewals atomic.Int32
	secret.RegisterLeased("leaseconc", func(context.Context, string) (string, *secret.Lease, error) {
		return "creds", &secret.Lease{
			Expires: time.Now().Add(time.Second), // inside the renewal margin
			Renew: func(context.Context) (time.Time, error) {
				renewals.Add(1)
				return time.Now().Add(time.Hour), nil
			},
		}, nil
	})
	ctx := context.Background()
	_, err := secret.Resolve(ctx, "leaseconc://db/creds")
	require.NoError(t, err)

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := secret.Resolve(ctx, "leaseconc://db/creds")
			assert.NoError(t, err)
			assert.Equal(t, "creds", v)
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), renewals.Load())
}
