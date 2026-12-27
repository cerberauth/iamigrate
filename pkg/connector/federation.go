package connector

import (
	"fmt"
	"sort"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// LinkFailedCode is the ImportError code for a linked identity that wasn't
// imported or linked: its account is imported without it.
const LinkFailedCode = "LINKED_IDENTITY_FAILED"

// FederatedLink is a federated identity to attach to a user, under the
// target's name for its provider.
type FederatedLink struct {
	Provider string
	Subject  string
}

// FederatedLinks returns u's federated identities under the names providers
// (mapping.yaml's providers, source name to target name) gives them, and
// those it gives none: a provider is never guessed.
func FederatedLinks(u cmf.User, providers map[string]string) (links []FederatedLink, unmapped []PendingLink) {
	for _, l := range u.LinkedIdentities {
		if l.Kind != cmf.LinkFederated {
			continue
		}
		if name := providers[l.Provider]; name != "" {
			links = append(links, FederatedLink{Provider: name, Subject: l.Subject})
			continue
		}
		unmapped = append(unmapped, PendingLink{SourceID: u.SourceID, Provider: l.Provider, Subject: l.Subject})
	}
	return links, unmapped
}

// CheckProviders reports a provider mapping.yaml's providers names that
// isn't one of the target's, known.
func CheckProviders(target string, providers map[string]string, known []string) error {
	has := make(map[string]bool, len(known))
	for _, k := range known {
		has[k] = true
	}
	var missing []string
	for _, name := range providers {
		if !has[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("%s: mapping.yaml's providers name identity providers the target doesn't have: %q", target, missing)
}
