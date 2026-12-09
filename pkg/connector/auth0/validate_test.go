package auth0

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/stretchr/testify/require"
)

func TestConnectorValidateUser(t *testing.T) {
	strict := &ConnectionConfig{}
	strict.Options.RequiresUsername = true
	strict.Options.Validation.Username = &UsernameValidation{Min: 3, Max: 5}

	tests := []struct {
		name     string
		cc       *ConnectionConfig
		user     cmf.User
		wantRule string // substring of the single expected problem's Rule; "" means no problems
		wantN    int    // expected problem count when > 1
	}{
		{
			name:     "valid user, no connection config",
			user:     cmf.User{SourceID: "u1", Emails: []cmf.Contact{{Value: "a@example.com"}}, Username: "alice"},
			wantRule: "",
		},
		{
			name:     "missing email",
			user:     cmf.User{SourceID: "u2"},
			wantRule: "required (Auth0 bulk import requires an email)",
		},
		{
			name:     "not an RFC 5322 email address",
			user:     cmf.User{SourceID: "u3", Emails: []cmf.Contact{{Value: "not-an-email"}}},
			wantRule: "not an RFC 5322 email address",
		},
		{
			name: "invalid phone format",
			user: cmf.User{
				SourceID: "u4",
				Emails:   []cmf.Contact{{Value: "a@example.com"}},
				Phones:   []cmf.Contact{{Value: "0123456789"}},
			},
			wantRule: "not an ITU-T E.164 number",
		},
		{
			name: "valid phone format",
			user: cmf.User{
				SourceID: "u5",
				Emails:   []cmf.Contact{{Value: "a@example.com"}},
				Phones:   []cmf.Contact{{Value: "+14155552671"}},
			},
			wantRule: "",
		},
		{
			name:     "username too long, default limits",
			user:     cmf.User{SourceID: "u6", Emails: []cmf.Contact{{Value: "a@example.com"}}, Username: strings.Repeat("a", 16)},
			wantRule: "length must be 1-15 characters",
		},
		{
			name:     "username invalid characters",
			user:     cmf.User{SourceID: "u7", Emails: []cmf.Contact{{Value: "a@example.com"}}, Username: "bad username"},
			wantRule: "characters Auth0 usernames don't allow",
		},
		{
			name:     "requires_username, missing",
			cc:       strict,
			user:     cmf.User{SourceID: "u8", Emails: []cmf.Contact{{Value: "a@example.com"}}},
			wantRule: "required (connection has requires_username)",
		},
		{
			name:     "connection-config overrides username length",
			cc:       strict,
			user:     cmf.User{SourceID: "u9", Emails: []cmf.Contact{{Value: "a@example.com"}}, Username: "ab"},
			wantRule: "length must be 3-5 characters",
		},
		{
			name:     "oversized user_metadata",
			user:     cmf.User{SourceID: "u10", Emails: []cmf.Contact{{Value: "a@example.com"}}, UserMetadata: map[string]any{"bio": strings.Repeat("x", maxMetadataBytes)}},
			wantRule: "exceeds 16384 bytes",
		},
		{
			name:     "email with a display name",
			user:     cmf.User{SourceID: "u11", Emails: []cmf.Contact{{Value: "Ann <a@example.com>"}}},
			wantRule: "not an RFC 5322 email address",
		},
		{
			name:     "reserved app_metadata key",
			user:     cmf.User{SourceID: "u12", Emails: []cmf.Contact{{Value: "a@example.com"}}, AppMetadata: map[string]any{"blocked": true, "plan": "pro"}},
			wantRule: "key is reserved by Auth0",
		},
		{
			name: "valid MFA factors",
			user: cmf.User{SourceID: "u13", Emails: []cmf.Contact{{Value: "a@example.com"}}, MFAFactors: []cmf.MFAFactor{
				{Type: cmf.MFATOTP, Value: "JBSWY3DPEHPK3PXP", Portable: true},
				{Type: cmf.MFASMS, Value: "+12125550001", Portable: true},
				{Type: cmf.MFAEmail, Value: "a@example.com", Portable: true},
			}},
		},
		{
			name: "padded or lowercase TOTP secret",
			user: cmf.User{SourceID: "u14", Emails: []cmf.Contact{{Value: "a@example.com"}}, MFAFactors: []cmf.MFAFactor{
				{Type: cmf.MFATOTP, Value: "jbswy3dpehpk3pxp======", Portable: true},
			}},
			wantRule: "not an unpadded RFC 4648 Base32 secret",
		},
		{
			name: "SMS factor without +",
			user: cmf.User{SourceID: "u15", Emails: []cmf.Contact{{Value: "a@example.com"}}, MFAFactors: []cmf.MFAFactor{
				{Type: cmf.MFASMS, Value: "2125550001", Portable: true},
			}},
			wantRule: "not an ITU-T E.164 number",
		},
		{
			name: "more than 10 MFA factors",
			user: cmf.User{SourceID: "u16", Emails: []cmf.Contact{{Value: "a@example.com"}}, MFAFactors: slices.Repeat(
				[]cmf.MFAFactor{{Type: cmf.MFATOTP, Value: "JBSWY3DPEHPK3PXP", Portable: true}}, 11)},
			wantRule: "at most 10 factors can be imported",
		},
		{
			name: "auth0| prefix doesn't count toward the user_id limit",
			user: cmf.User{SourceID: "auth0|" + strings.Repeat("a", maxUserIDLen), Emails: []cmf.Contact{{Value: "a@example.com"}}},
		},
		{
			name:     "user_id over the limit without its auth0| prefix",
			user:     cmf.User{SourceID: "auth0|" + strings.Repeat("a", maxUserIDLen+1), Emails: []cmf.Contact{{Value: "a@example.com"}}},
			wantRule: "user_id must be 1-128 characters",
		},
		{
			name:     "source_id that is only the auth0| prefix",
			user:     cmf.User{SourceID: "auth0|", Emails: []cmf.Contact{{Value: "a@example.com"}}},
			wantRule: "user_id must be 1-128 characters",
		},
		{
			name:     "empty source_id",
			user:     cmf.User{Emails: []cmf.Contact{{Value: "a@example.com"}}},
			wantRule: "user_id must be 1-128 characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Connector{ConnectionConfig: tt.cc}
			problems := c.ValidateUser(tt.user)
			if tt.wantRule == "" {
				require.Empty(t, problems)
				return
			}
			require.NotEmpty(t, problems)
			var found bool
			for _, p := range problems {
				if strings.Contains(p.Rule, tt.wantRule) {
					found = true
				}
				require.Equal(t, tt.user.SourceID, p.SourceID)
			}
			require.True(t, found, "expected a problem with rule containing %q, got %+v", tt.wantRule, problems)
		})
	}
}

func TestLoadConnectionConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "connection.json")
	require.NoError(t, os.WriteFile(path, []byte(`{
		"options": {
			"requires_username": true,
			"validation": {"username": {"min": 4, "max": 10}}
		}
	}`), 0o600))

	cc, err := LoadConnectionConfig(path)
	require.NoError(t, err)
	require.True(t, cc.Options.RequiresUsername)
	require.Equal(t, 4, cc.Options.Validation.Username.Min)
	require.Equal(t, 10, cc.Options.Validation.Username.Max)
}

func TestLoadConnectionConfigMissingFile(t *testing.T) {
	_, err := LoadConnectionConfig(filepath.Join(t.TempDir(), "missing.json"))
	require.Error(t, err)
}
