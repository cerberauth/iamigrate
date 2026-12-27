package importprep_test

import (
	"context"
	"io"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/strategy"
	"github.com/stretchr/testify/require"
)

func linkedMapping(builtin string) mapping.Mapping {
	return mapping.Mapping{Strategies: map[string]mapping.StrategyRef{strategy.IdentityLinked: {Strategy: builtin}}}
}

func accountWithLinks() cmf.User {
	password := &cmf.Password{Algorithm: cmf.AlgBcrypt, Hash: cmf.HashValue{Value: "h", Encoding: cmf.EncodingUTF8}, Portable: true}
	return cmf.User{
		CMFVersion: cmf.Version, SourceID: "u1",
		Emails:   []cmf.Contact{{Value: "a@example.com", Primary: true}},
		Password: password,
		LinkedIdentities: []cmf.LinkedIdentity{
			{Kind: cmf.LinkLocal, SourceID: "old1", Username: "ada", Emails: []cmf.Contact{{Value: "old@example.com"}}, Password: password},
			{Kind: cmf.LinkFederated, Provider: "google", Subject: "1"},
			{Kind: cmf.LinkLocal, Username: "countess"},
		},
	}
}

// prepared reads users as an import of a target without account linking does.
func prepareLinked(t *testing.T, m mapping.Mapping, users ...cmf.User) ([]cmf.User, connector.ImportReport) {
	t.Helper()
	a, err := importprep.New(m, func(string) error { return nil }, nil, importprep.WithTarget("firebase"))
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
	for _, u := range out {
		report.Succeeded = append(report.Succeeded, u.SourceID)
	}
	r.Report(&report)
	return out, report
}

func TestLinkedPrimaryPassword(t *testing.T) {
	users, report := prepareLinked(t, linkedMapping(strategy.LinkedPrimaryPassword), accountWithLinks())
	require.Len(t, users, 1)
	u := users[0]
	require.Equal(t, "ada", u.Username, "taken over, the account having none")
	require.Equal(t, []cmf.Contact{{Value: "a@example.com", Primary: true}}, u.Emails)
	require.Equal(t, []cmf.LinkedIdentity{{Kind: cmf.LinkFederated, Provider: "google", Subject: "1"}}, u.LinkedIdentities)
	require.Equal(t, []string{"u1"}, report.RequiresPasswordReset)
	require.Equal(t, []connector.PendingReset{{SourceID: "u1", Identifier: "old@example.com, ada"}}, report.LinkedPasswordResets)
	require.Equal(t, []connector.DroppedIdentifier{
		{SourceID: "u1", Kind: "email", Value: "old@example.com"},
		{SourceID: "u1", Kind: "username", Value: "countess"},
	}, report.DroppedIdentifiers)
}

func TestLinkedSplit(t *testing.T) {
	account := accountWithLinks()
	account.TargetIDs = map[string]string{"firebase": "6ba7b810-9dad-11d1-80b4-00c04fd430c8"}
	users, report := prepareLinked(t, linkedMapping(strategy.LinkedSplit), account)
	require.Len(t, users, 3)
	require.Equal(t, []string{"u1", "old1", "u1_linked_2"}, []string{users[0].SourceID, users[1].SourceID, users[2].SourceID})
	require.Empty(t, report.RequiresPasswordReset)
	require.Equal(t, account.Password, users[1].Password)
	require.Equal(t, map[string]any{"linked_to": "6ba7b810-9dad-11d1-80b4-00c04fd430c8"}, users[1].AppMetadata)
	// Derived from the account's, and the same on every run.
	id := users[1].TargetID("firebase")
	require.Regexp(t, "^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-", id)
	require.NotEqual(t, id, users[2].TargetID("firebase"))
	again, _ := prepareLinked(t, linkedMapping(strategy.LinkedSplit), account)
	require.Equal(t, id, again[1].TargetID("firebase"))
}

func TestCheckLinked(t *testing.T) {
	plain := cmf.User{CMFVersion: cmf.Version, SourceID: "plain"}
	err := importprep.CheckLinked(cmfReader(t, plain, accountWithLinks()), mapping.Mapping{}, connector.Capabilities{})
	require.ErrorContains(t, err, "1 user(s) have local linked identities (u1)")
	require.ErrorContains(t, err, "strategies.identity.linked")

	require.NoError(t, importprep.CheckLinked(cmfReader(t, accountWithLinks()), linkedMapping(strategy.LinkedSplit), connector.Capabilities{}))
	require.NoError(t, importprep.CheckLinked(cmfReader(t, accountWithLinks()), mapping.Mapping{}, connector.Capabilities{SupportsLinkedIdentities: true}))

	_, ok := importprep.LinkedProblem(accountWithLinks(), mapping.Mapping{}, connector.Capabilities{})
	require.True(t, ok)
	_, ok = importprep.LinkedProblem(plain, mapping.Mapping{}, connector.Capabilities{})
	require.False(t, ok)

	require.ErrorContains(t, strategy.Check(mapping.Mapping{Strategies: map[string]mapping.StrategyRef{
		strategy.IdentityLinked: {Handler: "h"},
	}}), "takes no handler")
	require.ErrorContains(t, strategy.Check(linkedMapping("merge")), "unknown strategy")
}

// A target that links natively ignores the strategy.
func TestLinkedIgnoredWithNativeLinking(t *testing.T) {
	a, err := importprep.New(linkedMapping(strategy.LinkedSplit), func(string) error { return nil }, nil, importprep.WithNativeLinking())
	require.NoError(t, err)
	r := importprep.NewReader(context.Background(), cmfReader(t, accountWithLinks()), a)
	u, _, err := r.ReadUser()
	require.NoError(t, err)
	require.Len(t, u.LinkedIdentities, 3)
	_, _, err = r.ReadUser()
	require.ErrorIs(t, err, io.EOF)
}

// What identity.linked says of a user that wasn't imported isn't reported.
func TestLinkedReportsImportedUsersOnly(t *testing.T) {
	a, err := importprep.New(linkedMapping(strategy.LinkedPrimaryPassword), func(string) error { return nil }, nil)
	require.NoError(t, err)
	r := importprep.NewReader(context.Background(), cmfReader(t, accountWithLinks()), a)
	_, _, err = r.ReadUser()
	require.NoError(t, err)
	report := connector.ImportReport{Failed: []connector.ImportError{{SourceID: "u1", Code: "REQUEST_ERROR"}}}
	r.Report(&report)
	require.Empty(t, report.RequiresPasswordReset)
	require.Empty(t, report.LinkedPasswordResets)
	require.Empty(t, report.DroppedIdentifiers)
}

// validate checks the users the import creates, not the account they're from.
func TestImportedUsers(t *testing.T) {
	u := accountWithLinks()
	ids := func(us []cmf.User) (out []string) {
		for _, u := range us {
			out = append(out, u.SourceID)
		}
		return out
	}
	require.Equal(t, []string{"u1", "old1", "u1_linked_2"}, ids(importprep.Imported(u, linkedMapping(strategy.LinkedSplit), "kratos", connector.Capabilities{})))
	merged := importprep.Imported(u, linkedMapping(strategy.LinkedPrimaryPassword), "kratos", connector.Capabilities{})
	require.Equal(t, []string{"u1"}, ids(merged))
	require.Equal(t, "ada", merged[0].Username)
	require.Equal(t, []cmf.User{u}, importprep.Imported(u, mapping.Mapping{}, "kratos", connector.Capabilities{}))
	require.Equal(t, []cmf.User{u}, importprep.Imported(u, linkedMapping(strategy.LinkedSplit), "auth0", connector.Capabilities{SupportsLinkedIdentities: true}))
}

// With identity.secondary set, it decides about the linked identities' emails
// too, rather than identity.linked dropping them.
func TestLinkedWithSecondary(t *testing.T) {
	for how, c := range map[string]struct {
		emails   []cmf.Contact
		metadata map[string]any
	}{
		strategy.SecondaryIdentifier: {[]cmf.Contact{{Value: "a@example.com", Primary: true}, {Value: "old@example.com"}}, nil},
		strategy.SecondaryMetadata:   {[]cmf.Contact{{Value: "a@example.com", Primary: true}}, map[string]any{"secondary_emails": []string{"old@example.com"}}},
	} {
		for _, linked := range []string{strategy.LinkedPrimaryPassword, strategy.Lazy} {
			t.Run(how+" "+linked, func(t *testing.T) {
				m := linkedMapping(linked)
				m.Strategies[strategy.IdentitySecondary] = mapping.StrategyRef{Strategy: how}
				users, report := prepareLinked(t, m, accountWithLinks())
				require.Len(t, users, 1)
				require.Equal(t, c.emails, users[0].Emails)
				require.Equal(t, c.metadata, users[0].AppMetadata)
				require.Equal(t, []connector.DroppedIdentifier{{SourceID: "u1", Kind: "username", Value: "countess"}}, report.DroppedIdentifiers)
			})
		}
	}
}
