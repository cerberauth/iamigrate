package importprep_test

import (
	"context"
	"io"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/firebase"
	"github.com/cerberauth/iamigrate/pkg/connector/keycloak"
	"github.com/cerberauth/iamigrate/pkg/connector/kratos"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/strategy"
	"github.com/stretchr/testify/require"
)

func secondaryMapping(builtin string) mapping.Mapping {
	return mapping.Mapping{Strategies: map[string]mapping.StrategyRef{strategy.IdentitySecondary: {Strategy: builtin}}}
}

func severalIdentifiers() cmf.User {
	return cmf.User{
		CMFVersion: cmf.Version, SourceID: "u1", Username: "ada",
		Emails: []cmf.Contact{{Value: "b@example.com"}, {Value: "a@example.com", Primary: true}},
		Phones: []cmf.Contact{{Value: "+12025550142"}, {Value: "+12025550143"}},
	}
}

// read prepares users for a target carrying limits, and reports on those it
// read as imported.
func read(t *testing.T, m mapping.Mapping, limits map[cmf.Identifier]int, users ...cmf.User) ([]cmf.User, connector.ImportReport) {
	t.Helper()
	a, err := importprep.New(m, func(string) error { return nil }, nil)
	require.NoError(t, err)
	r := importprep.NewReader(context.Background(), cmfReader(t, users...), a)
	r.CountLogins(limits)
	var out []cmf.User
	var report connector.ImportReport
	for {
		u, _, err := r.ReadUser()
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		out = append(out, u)
		report.Succeeded = append(report.Succeeded, u.SourceID)
	}
	r.ReportLogins(&report)
	return out, report
}

func dropped(kind cmf.Identifier, value string) connector.DroppedIdentifier {
	return connector.DroppedIdentifier{SourceID: "u1", Kind: string(kind), Value: value}
}

func TestSecondaryDropAndMetadata(t *testing.T) {
	limits := firebase.New(nil).Capabilities().LoginIdentifiers
	for _, builtin := range []string{strategy.SecondaryDrop, strategy.SecondaryMetadata} {
		users, report := read(t, secondaryMapping(builtin), limits, severalIdentifiers())
		u := users[0]
		require.Equal(t, []cmf.Contact{{Value: "a@example.com", Primary: true}}, u.Emails)
		require.Equal(t, []cmf.Contact{{Value: "+12025550142"}}, u.Phones)
		if builtin == strategy.SecondaryMetadata {
			require.Equal(t, map[string]any{"secondary_emails": []string{"b@example.com"}, "secondary_phones": []string{"+12025550143"}}, u.AppMetadata)
		} else {
			require.Empty(t, u.AppMetadata)
		}
		require.Equal(t, []connector.DroppedIdentifier{
			dropped(cmf.IdentifierEmail, "b@example.com"),
			dropped(cmf.IdentifierPhone, "+12025550143"),
			dropped(cmf.IdentifierUsername, "ada"), // Firebase has none
		}, report.DroppedIdentifiers)
	}
}

// Without a strategy, what a target carries only the first of is reported.
func TestUncarriedIdentifiersAreReported(t *testing.T) {
	_, report := read(t, mapping.Mapping{}, keycloak.New(nil).Capabilities().LoginIdentifiers, severalIdentifiers())
	require.Equal(t, []connector.DroppedIdentifier{
		dropped(cmf.IdentifierEmail, "a@example.com"),
		dropped(cmf.IdentifierPhone, "+12025550142"),
		dropped(cmf.IdentifierPhone, "+12025550143"),
	}, report.DroppedIdentifiers)

	// A phone that is the only identifier is the Keycloak username.
	phoneOnly := cmf.User{CMFVersion: cmf.Version, SourceID: "u1", Phones: []cmf.Contact{{Value: "+12025550142"}}}
	_, report = read(t, mapping.Mapping{}, keycloak.New(nil).Capabilities().LoginIdentifiers, phoneOnly)
	require.Empty(t, report.DroppedIdentifiers)

	_, report = read(t, mapping.Mapping{}, kratos.New(nil, "").Capabilities().LoginIdentifiers, severalIdentifiers())
	require.Empty(t, report.DroppedIdentifiers, "Kratos' capability has no limit on emails and phones")
}

func TestSecondaryChecks(t *testing.T) {
	require.ErrorContains(t, importprep.Check(secondaryMapping(strategy.SecondaryIdentifier), &firebase.Connector{}), "one email and one phone at most")
	require.NoError(t, importprep.Check(secondaryMapping(strategy.SecondaryIdentifier), &kratos.Connector{}))
	require.NoError(t, importprep.Check(secondaryMapping(strategy.SecondaryDrop), &firebase.Connector{}))

	require.Len(t, importprep.SecondaryProblems(severalIdentifiers(), mapping.Mapping{}), 1)
	require.Empty(t, importprep.SecondaryProblems(severalIdentifiers(), secondaryMapping(strategy.SecondaryDrop)))
	single := cmf.User{Emails: []cmf.Contact{{Value: "a@example.com"}}, Phones: []cmf.Contact{{Value: "+12025550142"}}}
	require.Empty(t, importprep.SecondaryProblems(single, mapping.Mapping{}))

	// Keycloak's phone and Firebase's username are flagged until decided.
	problems := (&keycloak.Connector{}).ValidateUser(severalIdentifiers())
	require.Len(t, problems, 1)
	require.Equal(t, "phones", problems[0].Field)
	require.Len(t, importprep.FilterProblems(problems, mapping.Mapping{}), 1)
	require.Empty(t, importprep.FilterProblems(problems, secondaryMapping(strategy.SecondaryMetadata)))
}
