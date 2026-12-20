package cognito

import (
	"context"
	"os"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// TestLiveCognitoImportVerifyAndUpsert imports into a pool of a disposable
// moto server (see .docker/moto/docker-compose.yml), reads the users back,
// and runs the verify and upsert paths. It only runs when COGNITO_ENDPOINT is
// set, so it's skipped in ordinary `go test ./...` runs.
//
// moto is an emulator, not Cognito: it proves the requests and responses
// match what the service documents, not that the service accepts them.
//
//	COGNITO_ENDPOINT  e.g. http://127.0.0.1:15000
func TestLiveCognitoImportVerifyAndUpsert(t *testing.T) {
	endpoint := os.Getenv("COGNITO_ENDPOINT")
	if endpoint == "" {
		t.Skip("skipping live Cognito emulator test: COGNITO_ENDPOINT not set")
	}
	ctx := context.Background()

	client := NewClient("eu-west-1", "", Credentials{AccessKeyID: "test", SecretAccessKey: "test"})
	client.Endpoint = endpoint

	var pool struct {
		UserPool struct {
			ID string `json:"Id"`
		}
	}
	require.NoError(t, client.call(ctx, "CreateUserPool", map[string]any{"PoolName": "iamigrate-live"}, &pool))
	require.NotEmpty(t, pool.UserPool.ID)
	client.UserPoolID = pool.UserPool.ID

	target := New(client)
	blocked := testUser("b")
	blocked.Blocked = true
	noPassword := testUser("n")
	noPassword.Password = nil

	report, err := target.Import(ctx, readerOf(t, testUser("a"), blocked, noPassword), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)
	require.Equal(t, []string{"a", "b", "n"}, report.Succeeded)
	require.Equal(t, []string{"a", "b"}, report.RequiresPasswordReset, "only users that had a password")
	for _, id := range []string{"a", "b", "n"} {
		require.NotEmpty(t, report.TargetIDs[id], "the sub of %s", id)
	}

	a, err := target.getUser(ctx, "a@example.com")
	require.NoError(t, err)
	require.True(t, a.Enabled)
	require.Equal(t, "CONFIRMED", a.UserStatus, "a user can use forgot password only once confirmed")
	given, _ := a.attr("given_name")
	require.Equal(t, "Ada", given)
	bUser, err := target.getUser(ctx, "b@example.com")
	require.NoError(t, err)
	require.False(t, bUser.Enabled, "a blocked user is disabled")

	// Verify finds every user, by username and by the sub of the report.
	diff, err := target.Verify(ctx, readerOf(t, testUser("a"), blocked, noPassword))
	require.NoError(t, err)
	require.Empty(t, diff.MissingInTarget)
	require.Empty(t, diff.AttributeDrift)
	require.Equal(t, 3, diff.TargetCount)

	// Without upsert, a second import is a conflict; with it, the changed
	// attribute is updated and the sub stays the same.
	changed := testUser("a")
	changed.Profile.GivenName = "Grace"
	report, err = target.Import(ctx, readerOf(t, changed), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Len(t, report.Failed, 1)
	require.True(t, target.IsConflict(report.Failed[0]))

	first := a.sub()
	report, err = target.Import(ctx, readerOf(t, changed), mapping.Mapping{}, connector.ImportOptions{Upsert: true})
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, report.Succeeded)
	require.Equal(t, first, report.TargetIDs["a"])
	a, err = target.getUser(ctx, "a@example.com")
	require.NoError(t, err)
	given, _ = a.attr("given_name")
	require.Equal(t, "Grace", given)

	// A user that was never imported is reported missing.
	diff, err = target.Verify(ctx, readerOf(t, testUser("ghost")))
	require.NoError(t, err)
	require.Equal(t, []string{"ghost"}, diff.MissingInTarget)
}
