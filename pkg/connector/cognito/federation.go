package cognito

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cerberauth/iamigrate/pkg/connector"
)

// attrIdentities is the user attribute listing the linked federated users,
// as JSON.
const attrIdentities = "identities"

// subjectAttribute names the SourceUser attribute holding a provider's
// subject.
const subjectAttribute = "Cognito_Subject"

// maxProviders is the most identity providers ListIdentityProviders returns
// at once.
const maxProviders = 60

type providerUser struct {
	ProviderName           string `json:"ProviderName"`
	ProviderAttributeName  string `json:"ProviderAttributeName,omitempty"`
	ProviderAttributeValue string `json:"ProviderAttributeValue"`
}

type linkRequest struct {
	UserPoolID      string       `json:"UserPoolId"`
	DestinationUser providerUser `json:"DestinationUser"`
	SourceUser      providerUser `json:"SourceUser"`
}

// checkProviders reports a provider of the mapping the pool has no identity
// provider for. A caller not allowed to list them isn't checked.
func (c *Connector) checkProviders(ctx context.Context, providers map[string]string) error {
	if len(providers) == 0 {
		return nil
	}
	var names []string
	token := ""
	for {
		req := map[string]any{"UserPoolId": c.Client.UserPoolID, "MaxResults": maxProviders}
		if token != "" {
			req["NextToken"] = token
		}
		var out struct {
			Providers []struct {
				ProviderName string `json:"ProviderName"`
			} `json:"Providers"`
			NextToken string `json:"NextToken"`
		}
		err := c.Client.call(ctx, "ListIdentityProviders", req, &out)
		if isCode(err, "AccessDeniedException") {
			return nil
		}
		if err != nil {
			return fmt.Errorf("cognito: listing identity providers: %w", err)
		}
		for _, p := range out.Providers {
			names = append(names, p.ProviderName)
		}
		if token = out.NextToken; token == "" {
			return connector.CheckProviders(Name, providers, names)
		}
	}
}

// link links the federated users of links into the user username, those it
// already has being left as they are, so a re-run finishes what was left.
// Deleting the user removes its links.
func (c *Connector) link(ctx context.Context, username string, links []connector.FederatedLink) error {
	if len(links) == 0 {
		return nil
	}
	user, err := c.getUser(ctx, username)
	if err != nil {
		return err
	}
	var linked []struct {
		ProviderName string `json:"providerName"`
		UserID       string `json:"userId"`
	}
	if raw, ok := user.attr(attrIdentities); ok {
		if err := json.Unmarshal([]byte(raw), &linked); err != nil {
			return fmt.Errorf("reading the identities attribute: %w", err)
		}
	}
	has := map[connector.FederatedLink]bool{}
	for _, l := range linked {
		has[connector.FederatedLink{Provider: l.ProviderName, Subject: l.UserID}] = true
	}
	var errs []error
	for _, l := range links {
		if has[l] {
			continue
		}
		err := c.Client.call(ctx, "AdminLinkProviderForUser", linkRequest{
			UserPoolID:      c.Client.UserPoolID,
			DestinationUser: providerUser{ProviderName: "Cognito", ProviderAttributeValue: username},
			SourceUser:      providerUser{ProviderName: l.Provider, ProviderAttributeName: subjectAttribute, ProviderAttributeValue: l.Subject},
		}, nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("linking %s: %w", l.Provider, err))
		}
	}
	return errors.Join(errs...)
}
