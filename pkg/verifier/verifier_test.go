package verifier_test

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/fixture"
	"github.com/cerberauth/iamigrate/pkg/verifier"
	"github.com/stretchr/testify/require"
)

const token = "0123456789abcdef"

func table(t *testing.T) *verifier.Table {
	t.Helper()
	hash := func(password string) cmf.Password {
		p, err := fixture.HashPassword(fixture.HashSpec{Algorithm: cmf.AlgSHA256}, password)
		require.NoError(t, err)
		return p
	}
	var buf bytes.Buffer
	require.NoError(t, verifier.Write(&buf, []connector.VerifierEntry{
		{
			SourceID: "u1", TargetID: "auth0|u1", Identifiers: []string{"Ada@example.com", "ada"},
			Passwords: []cmf.Password{hash("first"), hash("second")},
			Profile:   connector.VerifierProfile{Email: "Ada@example.com", EmailVerified: true, GivenName: "Ada"},
		},
		{SourceID: "u2", Identifiers: []string{"blocked@example.com"}, Passwords: []cmf.Password{hash("first")}, Profile: connector.VerifierProfile{Blocked: true}},
	}))
	tbl, err := verifier.Read(&buf)
	require.NoError(t, err)
	require.Len(t, tbl.Entries(), 2)
	return tbl
}

func TestHandler(t *testing.T) {
	var recorded []string
	fail := false
	srv := httptest.NewServer(verifier.Handler(table(t), token, func(e connector.VerifierEntry, id string) error {
		if fail {
			return errors.New("disk full")
		}
		recorded = append(recorded, e.SourceID+" "+id)
		return nil
	}))
	defer srv.Close()

	call := func(path, auth, body string) (int, string) {
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		require.NoError(t, err)
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, strings.TrimSpace(string(b))
	}

	// Without the token, nothing is checked.
	for _, auth := range []string{"", "wrong"} {
		status, _ := call("/kratos", auth, `{"identifier":"ada","password":"first"}`)
		require.Equal(t, http.StatusUnauthorized, status)
	}
	require.Empty(t, recorded)

	status, body := call("/kratos", token, `{"identifier":"ada@EXAMPLE.com","password":"second"}`)
	require.Equal(t, http.StatusOK, status)
	require.JSONEq(t, `{"status":"password_match"}`, body)
	for _, bad := range []string{
		`{"identifier":"ada","password":"wrong"}`,
		`{"identifier":"ada","password":""}`,
		`{"identifier":"nobody","password":"first"}`,
		`{"identifier":"blocked@example.com","password":"first"}`,
	} {
		status, _ = call("/kratos", token, bad)
		require.Equal(t, http.StatusForbidden, status, bad)
	}
	status, _ = call("/kratos", token, `{`)
	require.Equal(t, http.StatusBadRequest, status)

	status, body = call("/auth0", token, `{"email":"ada@example.com","password":"first"}`)
	require.Equal(t, http.StatusOK, status)
	require.JSONEq(t, `{"user_id":"u1","email":"Ada@example.com","email_verified":true,"given_name":"Ada"}`, body)
	status, _ = call("/auth0", token, `{"username":"ada","password":"wrong"}`)
	require.Equal(t, http.StatusUnauthorized, status)

	status, body = call("/cognito", token, `{"userName":"ada","password":"first"}`)
	require.Equal(t, http.StatusOK, status)
	require.JSONEq(t, `{"userAttributes":{"email":"Ada@example.com","email_verified":"true","given_name":"Ada"},"finalUserStatus":"CONFIRMED","messageAction":"SUPPRESS"}`, body)

	require.Equal(t, []string{"u1 ada@EXAMPLE.com", "u1 ada@example.com", "u1 ada"}, recorded)

	// A sign-in that can't be recorded fails.
	fail = true
	status, _ = call("/kratos", token, `{"identifier":"ada","password":"first"}`)
	require.Equal(t, http.StatusInternalServerError, status)
}
