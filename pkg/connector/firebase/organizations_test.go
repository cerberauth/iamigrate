package firebase

import (
	"testing"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/stretchr/testify/require"
)

// Tenants sharing a display name stay apart on targets matching
// organizations by name.
func TestOrganizationsWithTheSameDisplayName(t *testing.T) {
	require.Equal(t, []cmf.Organization{
		{SourceID: "acme-1", Name: "acme-1", DisplayName: "Acme"},
		{SourceID: "acme-2", Name: "acme-2", DisplayName: "acme"},
		{SourceID: "globex-3", Name: "globex", DisplayName: "globex"},
		{SourceID: "none-4", Name: "none-4"},
	}, organizations([]tenant{
		{Name: "projects/p/tenants/acme-1", DisplayName: "Acme"}, {Name: "projects/p/tenants/acme-2", DisplayName: "acme"},
		{Name: "projects/p/tenants/globex-3", DisplayName: "globex"}, {Name: "projects/p/tenants/none-4"},
	}))
}
