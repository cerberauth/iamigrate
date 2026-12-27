package kratos_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/fixture"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/stretchr/testify/require"
)

// TestLiveKratosSeveralIdentifiers logs in with every email and phone of a
// user imported against a schema with array identifier traits, all with the
// one password.
func TestLiveKratosSeveralIdentifiers(t *testing.T) {
	adminURL, publicURL := os.Getenv("KRATOS_ADMIN_URL"), os.Getenv("KRATOS_PUBLIC_URL")
	if adminURL == "" || publicURL == "" {
		t.Skip("skipping live Kratos integration test: KRATOS_ADMIN_URL/KRATOS_PUBLIC_URL not both set")
	}
	ctx := context.Background()
	id := fmt.Sprintf("many-%d", time.Now().UnixNano())
	phone := fmt.Sprintf("+1415555%04d", time.Now().UnixNano()%10000)
	const password = "correct-horse-battery-staple"
	hashed, err := fixture.HashPassword(fixture.HashSpec{Algorithm: cmf.AlgBcrypt, Params: map[string]string{"cost": "8"}}, password)
	require.NoError(t, err)
	user := bcryptUser(id)
	user.Password = &hashed
	user.Emails = []cmf.Contact{{Value: id + "@example.com", Verified: true, Primary: true}, {Value: id + "@work.example", Verified: true}}
	user.Phones = []cmf.Contact{{Value: phone, Verified: true}}

	c := kratos.New(kratos.NewClient(adminURL), "emails")
	report, err := c.Import(ctx, writeUsers(t, []cmf.User{user}), mapping.Mapping{}, connector.ImportOptions{})
	require.NoError(t, err)
	require.Empty(t, report.Failed)

	client := &kratosLoginClient{publicURL: publicURL}
	for _, identifier := range []string{id + "@example.com", id + "@work.example", phone} {
		require.NoError(t, client.login(ctx, identifier, password), identifier)
	}

	diff, err := c.Verify(ctx, writeUsers(t, []cmf.User{user}))
	require.NoError(t, err)
	require.Empty(t, diff.MissingInTarget)

	existing, found, err := c.Existing(ctx, user)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, report.TargetIDs[id], existing.ID)
}
