package importprep_test

import (
	"context"
	"io"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/auth0"
	"github.com/cerberauth/iamigrate/pkg/connector/cognito"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/strategy"
	"github.com/stretchr/testify/require"
)

func lazyMapping(hashes, linked bool) mapping.Mapping {
	m := mapping.Mapping{Strategies: map[string]mapping.StrategyRef{}}
	if hashes {
		m.Strategies[strategy.HashTranslate] = mapping.StrategyRef{Strategy: strategy.Lazy}
	}
	if linked {
		m.Strategies[strategy.IdentityLinked] = mapping.StrategyRef{Strategy: strategy.Lazy}
	}
	return m
}

func lazyRead(t *testing.T, m mapping.Mapping, caps connector.Capabilities, users ...cmf.User) ([]cmf.User, connector.ImportReport) {
	t.Helper()
	a, err := importprep.New(m, func(string) error { return nil }, nil, importprep.WithCapabilities(caps))
	require.NoError(t, err)
	r := importprep.NewReader(context.Background(), cmfReader(t, users...), a)
	var out []cmf.User
	for {
		u, _, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		out = append(out, u)
	}
	var report connector.ImportReport
	r.Report(&report)
	return out, report
}

func userWithPassword(id string, alg cmf.Algorithm) cmf.User {
	return cmf.User{
		CMFVersion: cmf.Version, SourceID: id, Emails: []cmf.Contact{{Value: id + "@example.com"}},
		Password: &cmf.Password{Algorithm: alg, Hash: cmf.HashValue{Value: "h", Encoding: cmf.EncodingUTF8}, Portable: true},
	}
}

func TestLazyUnsupportedHashes(t *testing.T) {
	caps := kratos.New(nil, "").Capabilities()
	users, report := lazyRead(t, lazyMapping(true, false), caps,
		userWithPassword("kept", cmf.AlgBcrypt), userWithPassword("lazy", cmf.AlgSHA1))
	require.Len(t, users, 2)
	require.NotNil(t, users[0].Password)
	require.False(t, users[0].MigratePassword)
	require.Nil(t, users[1].Password)
	require.True(t, users[1].MigratePassword)
	require.Len(t, report.Verifiers, 1)
	require.Equal(t, []string{"lazy@example.com"}, report.Verifiers[0].Identifiers)
	require.Len(t, report.Verifiers[0].Passwords, 1)
}

// A target whose hook only runs for users it doesn't have isn't given them.
func TestLazyOnSignInSkipsTheUser(t *testing.T) {
	users, report := lazyRead(t, lazyMapping(true, false), cognito.New(nil).Capabilities(), userWithPassword("u1", cmf.AlgBcrypt))
	require.Empty(t, users)
	require.Len(t, report.Skipped, 1)
	require.Equal(t, connector.MigratesCode, report.Skipped[0].Code)
	require.Equal(t, "u1", report.Verifiers[0].TargetID)
}

func TestLazyLinkedPasswords(t *testing.T) {
	users, report := lazyRead(t, lazyMapping(false, true), kratos.New(nil, "").Capabilities(), accountWithLinks())
	require.Len(t, users, 1)
	require.True(t, users[0].MigratePassword, "the hook checks either password")
	require.Equal(t, "ada", users[0].Username)
	require.Empty(t, report.RequiresPasswordReset)
	require.Len(t, report.Verifiers, 1)
	require.Equal(t, []string{"a@example.com", "old@example.com", "ada", "countess"}, report.Verifiers[0].Identifiers)
	require.Len(t, report.Verifiers[0].Passwords, 2)
}

func TestLazyNeedsALoginHook(t *testing.T) {
	require.ErrorContains(t, importprep.Check(lazyMapping(true, false), &firebase.Connector{}), "firebase has no login hook")
	require.ErrorContains(t, importprep.Check(lazyMapping(false, true), &cognito.Connector{}), "needs hash.translate: lazy too")
	require.NoError(t, importprep.Check(lazyMapping(true, true), &cognito.Connector{}))
	require.NoError(t, importprep.Check(lazyMapping(false, true), &kratos.Connector{}))
	require.NoError(t, importprep.Check(lazyMapping(false, true), &auth0.Connector{}), "auth0 links natively")
}

// A linked identity with no password to check is merged, not forgotten.
func TestLazyLinkedWithoutAPassword(t *testing.T) {
	u := userWithPassword("u1", cmf.AlgBcrypt)
	u.Username = "ada"
	u.LinkedIdentities = []cmf.LinkedIdentity{{Kind: cmf.LinkLocal, Username: "countess"}}
	a, err := importprep.New(lazyMapping(false, true), func(string) error { return nil }, nil, importprep.WithCapabilities(kratos.New(nil, "").Capabilities()))
	require.NoError(t, err)
	r := importprep.NewReader(t.Context(), cmfReader(t, u), a)
	got, _, err := r.ReadUser()
	require.NoError(t, err)
	require.NotNil(t, got.Password)
	require.Empty(t, got.LinkedIdentities)
	report := connector.ImportReport{Succeeded: []string{"u1"}}
	r.Report(&report)
	require.Empty(t, report.Verifiers)
	require.Equal(t, []connector.DroppedIdentifier{{SourceID: "u1", Kind: "username", Value: "countess"}}, report.DroppedIdentifiers)
}

// A target linking accounts has none to link into for a user it creates at
// their first sign-in: their linked identities are reported.
func TestLazyOnSignInReportsLinkedIdentities(t *testing.T) {
	a, err := importprep.New(lazyMapping(true, false), func(string) error { return nil }, nil,
		importprep.WithNativeLinking(), importprep.WithCapabilities(connector.Capabilities{LazyMigration: connector.LazyOnSignIn}))
	require.NoError(t, err)
	r := importprep.NewReader(t.Context(), cmfReader(t, accountWithLinks()), a)
	_, _, err = r.ReadUser()
	require.ErrorIs(t, err, io.EOF)
	var report connector.ImportReport
	r.Report(&report)
	require.Equal(t, connector.MigratesCode, report.Skipped[0].Code)
	require.Equal(t, []connector.DroppedIdentifier{
		{SourceID: "u1", Kind: "email", Value: "old@example.com"}, {SourceID: "u1", Kind: "username", Value: "countess"},
	}, report.DroppedIdentifiers)
}
