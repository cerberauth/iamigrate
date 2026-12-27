package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
)

// isConflictError reports Keycloak answering that a user with the same
// username or email exists.
func isConflictError(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusConflict
}

// findExisting returns the ID of the user that has username or email, "" if
// there is none. Both pointing at different users is an error: a merge would
// have to choose.
func (c *Connector) findExisting(ctx context.Context, username, email string) (string, error) {
	var found string
	for _, q := range []struct{ key, value string }{{attrUsername, username}, {attrEmail, email}} {
		if q.value == "" {
			continue
		}
		var users []userRepresentation
		query := url.Values{q.key: {q.value}, "exact": {jsonTrue}, "briefRepresentation": {jsonTrue}}
		if err := c.Client.doJSON(ctx, http.MethodGet, c.Client.adminPath("/users?"+query.Encode()), nil, &users); err != nil {
			return "", fmt.Errorf("keycloak: looking up %s: %w", q.value, err)
		}
		for _, u := range users {
			if found != "" && found != u.ID {
				return "", fmt.Errorf("keycloak: the username and email of the user belong to different users (%s and %s)", found, u.ID)
			}
			found = u.ID
		}
	}
	return found, nil
}

// Existing implements connector.ExistingFinder: the user that has u's
// username or email, without its credentials.
func (c *Connector) Existing(ctx context.Context, u cmf.User) (connector.ExistingUser, bool, error) {
	email := ""
	if len(u.Emails) > 0 {
		email = u.Emails[0].Value
	}
	id, err := c.findExisting(ctx, loginUsername(u), email)
	if err != nil || id == "" {
		return connector.ExistingUser{}, false, err
	}
	var rep map[string]any
	if err := c.Client.doJSON(ctx, http.MethodGet, c.Client.adminPath("/users/"+url.PathEscape(id)), nil, &rep); err != nil {
		return connector.ExistingUser{}, false, fmt.Errorf("keycloak: reading user %s: %w", id, err)
	}
	delete(rep, "credentials")
	return connector.ExistingUser{ID: id, Record: rep}, true, nil
}

// update brings the user that conflicts with body, a creation payload, up to
// date, and returns its ID.
//
// Replacing (merge false) overwrites the user with the payload through
// partialImport, which keeps its ID: everything the payload doesn't say is
// gone, its credentials included, which are the payload's. (A plain update
// can't set a password hash: it leaves credentials alone.)
//
// Merging keeps what the payload doesn't say: the payload's non-empty
// names, email and username win, its attributes are laid over the user's (a
// key the payload sets replaces that key's values), and `enabled` and
// `emailVerified` are the payload's. The user's credentials are kept: the
// payload's only fill in when the user has none at all, since the existing
// ones' secrets can't be read back to be kept through an overwrite.
func (c *Connector) update(ctx context.Context, body any, merge bool) (string, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		return "", fmt.Errorf("keycloak: reading the user to update: %w", err)
	}
	username, _ := in["username"].(string)
	email, _ := in["email"].(string)
	id, err := c.findExisting(ctx, username, email)
	if err != nil {
		return "", err
	}
	if id == "" {
		return "", errors.New("keycloak: the user in conflict couldn't be found by its username or email")
	}

	if !merge {
		return id, c.overwrite(ctx, id, in)
	}

	var existing map[string]any
	if err := c.Client.doJSON(ctx, http.MethodGet, c.Client.adminPath("/users/"+url.PathEscape(id)), nil, &existing); err != nil {
		return "", fmt.Errorf("keycloak: reading user %s: %w", id, err)
	}
	var creds []json.RawMessage
	if err := c.Client.doJSON(ctx, http.MethodGet, c.Client.adminPath("/users/"+url.PathEscape(id)+"/credentials"), nil, &creds); err != nil {
		return "", fmt.Errorf("keycloak: reading the credentials of user %s: %w", id, err)
	}
	merged := mergeUser(existing, in)
	if incoming, _ := in["credentials"].([]any); len(creds) == 0 && len(incoming) > 0 {
		merged["credentials"] = incoming
		return id, c.overwrite(ctx, id, merged)
	}
	delete(merged, "credentials")
	if _, err := c.Client.do(ctx, http.MethodPut, c.Client.adminPath("/users/"+url.PathEscape(id)), merged, nil); err != nil {
		return "", err
	}
	return id, nil
}

// overwrite replaces user id with rep, whole, through partialImport.
func (c *Connector) overwrite(ctx context.Context, id string, rep map[string]any) error {
	rep["id"] = id
	req := map[string]any{"ifResourceExists": "OVERWRITE", keyUsers: []any{rep}}
	var res struct {
		Overwritten int `json:"overwritten"`
		Results     []struct {
			Action string `json:"action"`
		} `json:"results"`
	}
	if err := c.Client.doJSON(ctx, http.MethodPost, c.Client.adminPath("/partialImport"), req, &res); err != nil {
		return err
	}
	if res.Overwritten != 1 {
		return fmt.Errorf("keycloak: overwriting user %s: partialImport overwrote %d users", id, res.Overwritten)
	}
	return nil
}

// mergeUser lays incoming over existing, field by field, as update says.
func mergeUser(existing, incoming map[string]any) map[string]any {
	out := make(map[string]any, len(existing))
	for k, v := range existing {
		out[k] = v
	}
	for _, k := range []string{attrUsername, attrEmail, attrFirstName, attrLastName} {
		if v, _ := incoming[k].(string); v != "" {
			out[k] = v
		}
	}
	for _, k := range []string{"enabled", "emailVerified"} {
		if v, ok := incoming[k]; ok {
			out[k] = v
		}
	}
	if in, _ := incoming["attributes"].(map[string]any); len(in) > 0 {
		attrs := map[string]any{}
		if ex, _ := existing["attributes"].(map[string]any); ex != nil {
			for k, v := range ex {
				attrs[k] = v
			}
		}
		for k, v := range in {
			attrs[k] = v
		}
		out["attributes"] = attrs
	}
	return out
}
