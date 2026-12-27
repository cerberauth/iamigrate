package auth0

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/progress"
)

const (
	// checkpointPageSize is the most a checkpoint-paginated endpoint returns.
	checkpointPageSize = 50
	// offsetPageSize is the most an offset-paginated endpoint returns.
	offsetPageSize = 100
)

// directory is the tenant's organizations and roles, and who belongs to
// them, by user_id.
type directory struct {
	connector.Directory
	memberships map[string][]cmf.Membership
	globalRoles map[string][]string
}

// apply sets u's memberships and global roles.
func (d *directory) apply(u *cmf.User) {
	if d == nil {
		return
	}
	u.Memberships = d.memberships[u.SourceID]
	u.GlobalRoles = d.globalRoles[u.SourceID]
}

// getPaced is a GET that waits out the rate limit: before the call once a
// response said there's nothing left, and by retrying a 429.
func getPaced(ctx context.Context, client *Client, limiter *rateLimiter, path string, out any) error {
	if err := limiter.wait(ctx); err != nil {
		return err
	}
	return retryTransient(ctx, isTransient, func() error {
		rl, err := client.doJSON(ctx, http.MethodGet, path, nil, out)
		limiter.observe(rl)
		if err != nil && rl.Limited {
			if werr := limiter.wait(ctx); werr != nil {
				return werr
			}
		}
		return err
	})
}

// checkpoint pages through a from/take paginated list, giving page the
// query of each page and reading the next one's starting point from it.
func checkpoint(query url.Values, page func(query string) (next string, err error)) error {
	query.Set("take", strconv.Itoa(checkpointPageSize))
	for {
		next, err := page(query.Encode())
		if err != nil || next == "" {
			return err
		}
		query.Set("from", next)
	}
}

// readDirectory reads the tenant's roles, organizations, their members and
// every role assignment.
func readDirectory(ctx context.Context, client *Client) (*directory, error) {
	d := &directory{memberships: map[string][]cmf.Membership{}, globalRoles: map[string][]string{}}
	limiter := &rateLimiter{}
	bar := progress.FromContext(ctx)

	if err := d.readRoles(ctx, client, limiter); err != nil {
		return nil, fmt.Errorf("auth0: reading roles: %w", err)
	}
	if err := d.readOrganizations(ctx, client, limiter); err != nil {
		return nil, fmt.Errorf("auth0: reading organizations: %w", err)
	}

	bar.Stage("reading role assignments", len(d.Roles))
	for _, role := range d.Roles {
		err := checkpoint(url.Values{}, func(query string) (string, error) {
			var out struct {
				Users []struct {
					UserID string `json:"user_id"`
				} `json:"users"`
				Next string `json:"next"`
			}
			err := getPaced(ctx, client, limiter, "/roles/"+url.PathEscape(role.SourceID)+"/users?"+query, &out)
			for _, u := range out.Users {
				d.globalRoles[u.UserID] = append(d.globalRoles[u.UserID], role.SourceID)
			}
			return out.Next, err
		})
		if err != nil {
			return nil, fmt.Errorf("auth0: reading the users of role %q: %w", role.Name, err)
		}
		bar.Add(1)
	}

	bar.Stage("reading organization members", len(d.Organizations))
	for _, org := range d.Organizations {
		if err := d.readMembers(ctx, client, limiter, org); err != nil {
			return nil, fmt.Errorf("auth0: reading the members of organization %q: %w", org.Name, err)
		}
		bar.Add(1)
	}
	return d, nil
}

func (d *directory) readRoles(ctx context.Context, client *Client, limiter *rateLimiter) error {
	for page := 0; ; page++ {
		var out struct {
			Roles []struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"roles"`
			Total int `json:"total"`
		}
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(offsetPageSize)}, "include_totals": {strconv.FormatBool(true)}}
		if err := getPaced(ctx, client, limiter, "/roles?"+q.Encode(), &out); err != nil {
			return err
		}
		for _, r := range out.Roles {
			d.Roles = append(d.Roles, cmf.Role{SourceID: r.ID, Name: r.Name, Description: r.Description})
		}
		if len(out.Roles) == 0 || len(d.Roles) >= out.Total {
			return nil
		}
	}
}

func (d *directory) readOrganizations(ctx context.Context, client *Client, limiter *rateLimiter) error {
	return checkpoint(url.Values{}, func(query string) (string, error) {
		var out struct {
			Organizations []struct {
				ID          string         `json:"id"`
				Name        string         `json:"name"`
				DisplayName string         `json:"display_name"`
				Metadata    map[string]any `json:"metadata"`
			} `json:"organizations"`
			Next string `json:"next"`
		}
		err := getPaced(ctx, client, limiter, "/organizations?"+query, &out)
		for _, o := range out.Organizations {
			d.Organizations = append(d.Organizations, cmf.Organization{
				SourceID: o.ID, Name: o.Name, DisplayName: o.DisplayName, Metadata: o.Metadata,
			})
		}
		return out.Next, err
	})
}

// readMembers adds org's members, with the roles each has in it, to their
// memberships.
func (d *directory) readMembers(ctx context.Context, client *Client, limiter *rateLimiter, org cmf.Organization) error {
	return checkpoint(url.Values{queryFields: {keyUserID + ",roles"}, "include_fields": {strconv.FormatBool(true)}}, func(query string) (string, error) {
		var out struct {
			Members []struct {
				UserID string `json:"user_id"`
				Roles  []struct {
					ID string `json:"id"`
				} `json:"roles"`
			} `json:"members"`
			Next string `json:"next"`
		}
		err := getPaced(ctx, client, limiter, "/organizations/"+url.PathEscape(org.SourceID)+"/members?"+query, &out)
		for _, m := range out.Members {
			membership := cmf.Membership{Organization: org.SourceID}
			for _, r := range m.Roles {
				membership.Roles = append(membership.Roles, r.ID)
			}
			slices.Sort(membership.Roles)
			d.memberships[m.UserID] = append(d.memberships[m.UserID], membership)
		}
		return out.Next, err
	})
}
