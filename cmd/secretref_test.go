package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A token given as a reference is resolved when a request is sent, and fetched
// again when the API refuses it.
func TestAuth0TokenReferenceFollowsARotation(t *testing.T) {
	valid := "tok-1"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+valid {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	t.Setenv("IAMIGRATE_TEST_A0_TOKEN", "tok-1")
	c, err := (&auth0Flags{domain: "tenant.example.com", token: "env://IAMIGRATE_TEST_A0_TOKEN"}).client()
	require.NoError(t, err)
	get := func() int {
		resp, err := c.HTTP.Get(srv.URL)
		require.NoError(t, err)
		resp.Body.Close()
		return resp.StatusCode
	}
	assert.Equal(t, http.StatusOK, get())
	valid = "tok-2"
	t.Setenv("IAMIGRATE_TEST_A0_TOKEN", "tok-2")
	assert.Equal(t, http.StatusOK, get(), "the rotated token is fetched again, with no restart")
}

func TestUnknownSecretSchemeIsAnErrorListingTheRegisteredOnes(t *testing.T) {
	c, err := (&auth0Flags{domain: "tenant.example.com", clientID: "id", clientSecret: "nosuch://x"}).client()
	require.NoError(t, err)
	_, err = c.Credentials.Token(t.Context(), http.DefaultClient)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "registered")
	assert.Contains(t, err.Error(), "env")
}

func TestSQLDSNReferenceIsResolvedAndURLsAreNot(t *testing.T) {
	t.Setenv("IAMIGRATE_TEST_DSN_REF", "postgres://resolved/db")
	dsn, err := resolveDSN("env://IAMIGRATE_TEST_DSN_REF", "", envSQLDSN)
	require.NoError(t, err)
	assert.Equal(t, "postgres://resolved/db", dsn)

	dsn, err = resolveDSN("postgres://user:pw@host/db", "", envSQLDSN)
	require.NoError(t, err)
	assert.Equal(t, "postgres://user:pw@host/db", dsn)
}

func TestIdentityCanBeASecretReference(t *testing.T) {
	recipient, identityFile := newAgeKey(t)
	b, err := os.ReadFile(identityFile)
	require.NoError(t, err)
	t.Setenv("IAMIGRATE_TEST_AGE_KEY", string(b))

	dir := t.TempDir()
	generateFixture(t, dir, "--encrypt", recipient)
	stdout, _, err := runRootCmd(t, "validate", "--target", "kratos", "--in", filepath.Join(dir, "users.cmf.jsonl.gz"), "--identity", "env://IAMIGRATE_TEST_AGE_KEY")
	require.NoError(t, err)
	assert.Contains(t, stdout, "checked 5 users")
}
