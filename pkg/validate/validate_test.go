package validate_test

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	. "github.com/cerberauth/iamigrate/pkg/validate"
	"github.com/stretchr/testify/require"
)

func TestCheckUser(t *testing.T) {
	caps := connector.Capabilities{
		HashAlgorithms: []cmf.Algorithm{cmf.AlgBcrypt},
		MFATypes:       []cmf.MFAType{cmf.MFATOTP},
	}

	tests := []struct {
		name string
		user cmf.User
		want []connector.Problem
	}{
		{
			name: "supported algorithm and MFA type: no problems",
			user: cmf.User{
				SourceID: "u1",
				Password: &cmf.Password{Algorithm: cmf.AlgBcrypt},
				MFAFactors: []cmf.MFAFactor{
					{Type: cmf.MFATOTP, Portable: true},
				},
			},
			want: nil,
		},
		{
			name: "unsupported algorithm",
			user: cmf.User{SourceID: "u2", Password: &cmf.Password{Algorithm: cmf.AlgSHA1, Portable: true}},
			want: []connector.Problem{
				{SourceID: "u2", Field: "password.algorithm", Rule: "unsupported by target", Value: "sha1"},
			},
		},
		{
			name: "non-portable unsupported algorithm is not flagged",
			user: cmf.User{SourceID: "u5", Password: &cmf.Password{Algorithm: cmf.AlgSHA1}},
			want: nil,
		},
		{
			name: "unsupported portable MFA type",
			user: cmf.User{
				SourceID:   "u3",
				MFAFactors: []cmf.MFAFactor{{Type: cmf.MFASMS, Portable: true}},
			},
			want: []connector.Problem{
				{SourceID: "u3", Field: "mfa_factors.type", Rule: "unsupported by target", Value: "sms"},
			},
		},
		{
			name: "non-portable unsupported MFA type is not flagged",
			user: cmf.User{
				SourceID:   "u4",
				MFAFactors: []cmf.MFAFactor{{Type: cmf.MFASMS, Portable: false}},
			},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, CheckUser(tt.user, caps))
		})
	}
}

func TestDupTracker(t *testing.T) {
	d := NewDupTracker()

	require.Empty(t, d.Check(cmf.User{
		SourceID: "u1",
		Emails:   []cmf.Contact{{Value: "a@example.com"}},
		Username: "alice",
		Phones:   []cmf.Contact{{Value: "+14155552671"}},
	}))

	problems := d.Check(cmf.User{
		SourceID: "u2",
		Emails:   []cmf.Contact{{Value: "A@EXAMPLE.COM"}},
		Username: "alice",
		Phones:   []cmf.Contact{{Value: "+14155552671"}},
	})
	require.Len(t, problems, 3)
	for _, p := range problems {
		require.Equal(t, "u2", p.SourceID)
		require.Equal(t, "duplicate of u1 within file", p.Rule)
	}

	require.Empty(t, d.Check(cmf.User{
		SourceID: "u3",
		Emails:   []cmf.Contact{{Value: "c@example.com"}},
		Username: "carol",
		Phones:   []cmf.Contact{{Value: "+14155552672"}},
	}))
}

func TestCheckUserAcceptsAPasswordWhenTheTargetTakesNone(t *testing.T) {
	u := cmf.User{SourceID: "u1", Password: &cmf.Password{Algorithm: cmf.AlgBcrypt, Portable: true}}

	require.Len(t, CheckUser(u, connector.Capabilities{}), 1)
	require.Empty(t, CheckUser(u, connector.Capabilities{NoPasswords: true}))
}

func TestNeedsReset(t *testing.T) {
	reset := &cmf.Password{Algorithm: cmf.AlgSHA1}
	linked := cmf.User{LinkedIdentities: []cmf.LinkedIdentity{{Kind: cmf.LinkLocal, Password: reset}}}

	require.True(t, NeedsReset(cmf.User{Password: reset}, connector.Capabilities{}))
	require.False(t, NeedsReset(cmf.User{Password: &cmf.Password{Algorithm: cmf.AlgSHA1, Portable: true}}, connector.Capabilities{}))
	require.False(t, NeedsReset(cmf.User{}, connector.Capabilities{}))
	require.True(t, NeedsReset(linked, connector.Capabilities{SupportsLinkedIdentities: true}))
	require.False(t, NeedsReset(linked, connector.Capabilities{}))
}

func TestDirectoryChecker(t *testing.T) {
	orgs := []cmf.Organization{{SourceID: "o1", Name: "Acme"}, {SourceID: "o2", Name: "acme"}}
	roles := []cmf.Role{{SourceID: "admin", Name: "Admin"}}
	u := cmf.User{
		SourceID:    "u1",
		Memberships: []cmf.Membership{{Organization: "o1", Roles: []string{"admin", "ghost"}}, {Organization: "o9"}},
		GlobalRoles: []string{"admin"},
	}

	d, problems := NewDirectoryChecker(orgs, roles, connector.Capabilities{SupportsOrgs: true, SupportsRoles: true})
	require.Equal(t, []connector.Problem{
		{SourceID: "o2", Field: "organizations.name", Rule: "duplicate of organization o1", Value: "acme"},
	}, problems)
	require.Equal(t, []connector.Problem{
		{SourceID: "u1", Field: "memberships.roles", Rule: "unknown role", Value: "ghost"},
		{SourceID: "u1", Field: "memberships.organization", Rule: "unknown organization", Value: "o9"},
	}, d.Check(u))

	d, _ = NewDirectoryChecker(orgs, roles, connector.Capabilities{})
	require.Equal(t, []connector.Problem{
		{SourceID: "u1", Field: "memberships.organization", Rule: "organizations unsupported by target", Value: "o1"},
		{SourceID: "u1", Field: "memberships.roles", Rule: "unknown role", Value: "ghost"},
		{SourceID: "u1", Field: "memberships.roles", Rule: "roles unsupported by target", Value: "admin,ghost"},
		{SourceID: "u1", Field: "memberships.organization", Rule: "unknown organization", Value: "o9"},
		{SourceID: "u1", Field: "memberships.organization", Rule: "organizations unsupported by target", Value: "o9"},
		{SourceID: "u1", Field: "global_roles", Rule: "roles unsupported by target", Value: "admin"},
	}, d.Check(u))

	require.Empty(t, d.Check(cmf.User{SourceID: "u2"}))
}

func TestDupTrackerLinkedIdentities(t *testing.T) {
	d := NewDupTracker()
	email := func(v string) []cmf.Contact { return []cmf.Contact{{Value: v}} }
	require.Empty(t, d.Check(cmf.User{SourceID: "u1", Emails: email("a@example.com"), LinkedIdentities: []cmf.LinkedIdentity{
		{Kind: cmf.LinkLocal, Emails: email("A@example.com")}, // its own account's
		{Kind: cmf.LinkLocal, Emails: email("b@example.com"), Username: "bee"},
		{Kind: cmf.LinkFederated, Provider: "google", Subject: "1"},
	}}))
	problems := d.Check(cmf.User{SourceID: "u2", Username: "bee", LinkedIdentities: []cmf.LinkedIdentity{
		{Kind: cmf.LinkLocal, Emails: email("b@example.com")},
		{Kind: cmf.LinkFederated, Provider: "google", Subject: "1"},
		{Kind: cmf.LinkFederated, Provider: "github", Subject: "1"},
	}})
	var fields []string
	for _, p := range problems {
		fields = append(fields, p.Field)
	}
	require.Equal(t, []string{"username", "linked_identities.emails", "linked_identities.subject"}, fields)
}
