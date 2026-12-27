package keycloak

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
)

// federatedIdentity is a Keycloak FederatedIdentityRepresentation.
type federatedIdentity struct {
	IdentityProvider string `json:"identityProvider"`
	UserID           string `json:"userId"`
	UserName         string `json:"userName"`
}

// checkProviders reports a provider of the mapping the realm has no identity
// provider for. A client not allowed to list them isn't checked.
func (c *Connector) checkProviders(ctx context.Context, providers map[string]string) error {
	if len(providers) == 0 {
		return nil
	}
	var idps []struct {
		Alias string `json:"alias"`
	}
	err := c.Client.doJSON(ctx, http.MethodGet, c.Client.adminPath("/identity-provider/instances"), nil, &idps)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden {
		return nil
	}
	if err != nil {
		return fmt.Errorf("keycloak: listing identity providers: %w", err)
	}
	aliases := make([]string, len(idps))
	for i, idp := range idps {
		aliases[i] = idp.Alias
	}
	return connector.CheckProviders(Name, providers, aliases)
}

// link attaches links to the user userID, one already attached being left
// as it is.
func (c *Connector) link(ctx context.Context, userID, userName string, links []connector.FederatedLink) error {
	path := c.Client.adminPath("/users/" + url.PathEscape(userID) + "/federated-identity")
	var errs []error
	for _, l := range links {
		name := userName
		if name == "" {
			name = l.Subject
		}
		err := c.Client.doJSON(ctx, http.MethodPost, path+"/"+url.PathEscape(l.Provider),
			federatedIdentity{IdentityProvider: l.Provider, UserID: l.Subject, UserName: name}, nil)
		if isConflictError(err) && c.linked(ctx, path, l) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("linking %s: %w", l.Provider, err))
		}
	}
	return errors.Join(errs...)
}

func (c *Connector) linked(ctx context.Context, path string, l connector.FederatedLink) bool {
	var existing []federatedIdentity
	if err := c.Client.doJSON(ctx, http.MethodGet, path, nil, &existing); err != nil {
		return false
	}
	for _, e := range existing {
		if e.IdentityProvider == l.Provider && e.UserID == l.Subject {
			return true
		}
	}
	return false
}

// federatedIdentities are the social and enterprise logins a realm export
// lists for a user.
func federatedIdentities(rep userRepresentation) []cmf.LinkedIdentity {
	var out []cmf.LinkedIdentity
	for _, f := range rep.FederatedIdentities {
		if f.IdentityProvider != "" && f.UserID != "" {
			out = append(out, cmf.LinkedIdentity{Kind: cmf.LinkFederated, Provider: f.IdentityProvider, Subject: f.UserID})
		}
	}
	return out
}
