package firebase

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
)

// tenantPageSize is the most projects.tenants.list returns at once.
const tenantPageSize = 100

// algScrypt is the only tenant password hash algorithm CMF can carry.
const algScrypt = "SCRYPT"

// tenant is an Identity Platform tenant.
type tenant struct {
	// Name is the resource path, projects/<project>/tenants/<id>.
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	// HashConfig is the tenant's own password hash parameters, only returned
	// by tenants.get, and only to a caller allowed to read them.
	HashConfig *struct {
		Algorithm     string `json:"algorithm"`
		SignerKey     string `json:"signerKey"`
		SaltSeparator string `json:"saltSeparator"`
		Rounds        int    `json:"rounds"`
		MemoryCost    int    `json:"memoryCost"`
	} `json:"hashConfig"`
}

func (t tenant) id() string { return path.Base(t.Name) }

// organizations is tenants as CMF organizations, named by their display name.
// Several tenants may share one, but targets match organizations by name:
// those are named by their ID, so they don't end up as one.
func organizations(tenants []tenant) []cmf.Organization {
	shared := map[string]int{}
	for _, t := range tenants {
		shared[strings.ToLower(t.DisplayName)]++
	}
	out := make([]cmf.Organization, len(tenants))
	for i, t := range tenants {
		name := strings.ToLower(t.DisplayName)
		if name == "" || shared[name] > 1 {
			name = strings.ToLower(t.id())
		}
		out[i] = cmf.Organization{SourceID: t.id(), Name: name, DisplayName: t.DisplayName}
	}
	return out
}

// scrypt is t's password hash configuration, nil when it has none that can
// be read.
func (t tenant) scrypt() (*iamhash.FirebaseScryptConfig, error) {
	h := t.HashConfig
	if h == nil || h.Algorithm != algScrypt || h.SignerKey == "" {
		return nil, nil
	}
	cfg := &iamhash.FirebaseScryptConfig{
		SignerKey: h.SignerKey, SaltSeparator: h.SaltSeparator, Rounds: h.Rounds, MemCost: h.MemoryCost,
	}
	return cfg, cfg.Validate()
}

func (c *Client) tenantsPath() string {
	return "/v2/projects/" + url.PathEscape(c.ProjectID) + "/tenants"
}

// tenantAccountsPath returns the path of a tenant's accounts ending in
// suffix, or of the project's own accounts when tenantID is empty.
func (c *Client) tenantAccountsPath(tenantID, suffix string) string {
	if tenantID == "" {
		return c.projectPath(suffix)
	}
	return "/v1/projects/" + url.PathEscape(c.ProjectID) + "/tenants/" + url.PathEscape(tenantID) + "/accounts" + suffix
}

// listTenants returns the project's tenants, each with its hash
// configuration.
func (c *Client) listTenants(ctx context.Context) ([]tenant, error) {
	var tenants []tenant
	pageToken := ""
	for {
		q := url.Values{"pageSize": {strconv.Itoa(tenantPageSize)}}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		var page struct {
			Tenants       []tenant `json:"tenants"`
			NextPageToken string   `json:"nextPageToken"`
		}
		if err := c.doJSON(ctx, http.MethodGet, c.tenantsPath()+"?"+q.Encode(), nil, &page); err != nil {
			return nil, fmt.Errorf("firebase: listing tenants: %w", err)
		}
		tenants = append(tenants, page.Tenants...)
		if pageToken = page.NextPageToken; pageToken == "" {
			break
		}
	}
	for i := range tenants {
		var t tenant
		if err := c.doJSON(ctx, http.MethodGet, c.tenantsPath()+"/"+url.PathEscape(tenants[i].id()), nil, &t); err != nil {
			return nil, fmt.Errorf("firebase: reading tenant %s: %w", tenants[i].id(), err)
		}
		tenants[i].HashConfig = t.HashConfig
	}
	return tenants, nil
}
