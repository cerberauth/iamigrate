package kratos

import (
	"slices"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
)

// credentialOIDC is Kratos' social sign-in credential type.
const credentialOIDC = "oidc"

// addFederated gives id an oidc credential for links, whose providers are
// the IDs of Kratos' OpenID Connect provider configuration.
func addFederated(id *identity, links []connector.FederatedLink) {
	if len(links) == 0 {
		return
	}
	providers := make([]map[string]string, len(links))
	for i, l := range links {
		providers[i] = map[string]string{"provider": l.Provider, "subject": l.Subject}
	}
	if id.Credentials == nil {
		id.Credentials = map[string]identityCred{}
	}
	id.Credentials[credentialOIDC] = identityCred{Config: map[string]any{"providers": providers}}
}

// federatedIdentities reads an identity's social sign-ins, whose
// identifiers are "provider:subject".
func federatedIdentities(id identity) []cmf.LinkedIdentity {
	identifiers := slices.Clone(id.Credentials[credentialOIDC].Identifiers)
	slices.Sort(identifiers)
	var out []cmf.LinkedIdentity
	for _, identifier := range identifiers {
		provider, subject, ok := strings.Cut(identifier, ":")
		if ok && provider != "" && subject != "" {
			out = append(out, cmf.LinkedIdentity{Kind: cmf.LinkFederated, Provider: provider, Subject: subject})
		}
	}
	return out
}
