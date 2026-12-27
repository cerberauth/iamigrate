package kratos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/importprep"
)

// includeCredentials asks the Admin API to show which credentials an
// identity has, which it leaves out otherwise.
const includeCredentials = "include_credential=password&include_credential=totp&include_credential=lookup_secret"

// isConflictError reports Kratos answering that an identity with the same
// identifier exists.
func isConflictError(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict
}

// identifierValues are the identifiers traits holds, under layout l.
func identifierValues(traits map[string]any, l traitLayout) []string {
	var out []string
	add := func(v any) {
		if s, ok := v.(string); ok && s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, name := range identifierTraitNames {
		add(traits[name])
	}
	for _, array := range []string{l.emails, l.phones} {
		switch entries := traits[array].(type) {
		case []string:
			for _, e := range entries {
				add(e)
			}
		case []any:
			for _, e := range entries {
				add(e)
			}
		}
	}
	return out
}

// findExisting returns the identity that has any identifier of traits (an
// email, a username or a phone number), nil if there is none. Identifiers
// that point at different identities are an error: a merge would have to
// choose.
func (c *Connector) findExisting(ctx context.Context, traits map[string]any) (*identity, error) {
	var found *identity
	for _, value := range identifierValues(traits, c.imported) {
		var matches []identity
		path := "/admin/identities?credentials_identifier=" + url.QueryEscape(value) + "&" + includeCredentials
		if _, err := c.Client.doJSON(ctx, http.MethodGet, path, nil, &matches); err != nil {
			return nil, fmt.Errorf("kratos: looking up %s: %w", value, err)
		}
		for i := range matches {
			if found != nil && found.ID != matches[i].ID {
				return nil, fmt.Errorf("kratos: the identifiers of the user belong to different identities (%s and %s)", found.ID, matches[i].ID)
			}
			found = &matches[i]
		}
	}
	return found, nil
}

// Existing implements connector.ExistingFinder: the identity that has u's
// identifiers, without its credentials.
func (c *Connector) Existing(ctx context.Context, u cmf.User) (connector.ExistingUser, bool, error) {
	id, err := c.findExisting(ctx, buildTraitsWith(u, c.imported))
	if err != nil || id == nil {
		return connector.ExistingUser{}, false, err
	}
	rec := map[string]any{
		"schema_id": id.SchemaID, "traits": id.Traits, "state": id.State,
		"metadata_public": id.MetadataPublic, "metadata_admin": id.MetadataAdmin,
	}
	return connector.ExistingUser{ID: id.ID, Record: rec}, true, nil
}

// update brings the identity that conflicts with body, a creation payload,
// up to date, and returns its ID.
//
// Replacing (merge false) sets its traits, state and metadata to the
// payload's, and its password to the payload's if the payload has one. Merging
// keeps what the payload doesn't say: traits and metadata are deep-merged
// (the payload's keys win), the state is the payload's, and credentials the
// identity already has are kept; the payload's only fill in a credential type
// the identity lacks. Either way verification status isn't touched: the Admin
// API's update ignores `verifiable_addresses`.
func (c *Connector) update(ctx context.Context, body any, merge bool) (string, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	var in struct {
		SchemaID       string                  `json:"schema_id"`
		Traits         map[string]any          `json:"traits"`
		State          string                  `json:"state"`
		MetadataPublic map[string]any          `json:"metadata_public"`
		MetadataAdmin  map[string]any          `json:"metadata_admin"`
		Credentials    map[string]identityCred `json:"credentials"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("kratos: reading the identity to update: %w", err)
	}
	existing, err := c.findExisting(ctx, in.Traits)
	if err != nil {
		return "", err
	}
	if existing == nil {
		return "", errors.New("kratos: the identity in conflict couldn't be found by its identifiers")
	}

	put := map[string]any{"schema_id": in.SchemaID, "traits": in.Traits, "state": in.State}
	if in.SchemaID == "" {
		put["schema_id"] = existing.SchemaID
	}
	if in.State == "" {
		put["state"] = existing.State
	}
	if in.MetadataPublic != nil {
		put["metadata_public"] = in.MetadataPublic
	}
	if in.MetadataAdmin != nil {
		put["metadata_admin"] = in.MetadataAdmin
	}
	creds := in.Credentials
	if merge {
		put["schema_id"] = existing.SchemaID
		put["traits"] = importprep.DeepMerge(existing.Traits, in.Traits)
		put["metadata_public"] = importprep.DeepMerge(existing.MetadataPublic, in.MetadataPublic)
		put["metadata_admin"] = importprep.DeepMerge(existing.MetadataAdmin, in.MetadataAdmin)
		creds = map[string]identityCred{}
		for typ, cred := range in.Credentials {
			if _, has := existing.Credentials[typ]; !has {
				creds[typ] = cred
			}
		}
	}
	if len(creds) > 0 {
		put["credentials"] = creds
	}

	var updated identity
	if _, err := c.Client.doJSON(ctx, http.MethodPut, "/admin/identities/"+url.PathEscape(existing.ID), put, &updated); err != nil {
		return "", err
	}
	if updated.ID != "" {
		return updated.ID, nil
	}
	return existing.ID, nil
}
