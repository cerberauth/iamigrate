package keycloak

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/storage"
)

// builtinClients are the clients every realm has, whose roles are
// Keycloak's own.
var builtinClients = []string{
	"account", "account-console", "admin-cli", "broker", "realm-management", "security-admin-console",
}

// realmDirectory is what a realm export says about roles, groups and
// organizations.
type realmDirectory struct {
	Realm string `json:"-"`
	Roles struct {
		Realm  []roleRepresentation            `json:"realm"`
		Client map[string][]roleRepresentation `json:"client"`
	} `json:"-"`
	Groups        []groupRepresentation        `json:"-"`
	Organizations []organizationRepresentation `json:"-"`
}

type roleRepresentation struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type groupRepresentation struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Path        string                `json:"path"`
	Attributes  map[string][]string   `json:"attributes"`
	RealmRoles  []string              `json:"realmRoles"`
	ClientRoles map[string][]string   `json:"clientRoles"`
	SubGroups   []groupRepresentation `json:"subGroups"`
}

type organizationRepresentation struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Alias      string              `json:"alias"`
	Attributes map[string][]string `json:"attributes"`
	Domains    []struct {
		Name     string `json:"name"`
		Verified bool   `json:"verified"`
	} `json:"domains"`
	Members []struct {
		Username string `json:"username"`
	} `json:"members"`
}

// directory is the organizations and roles to export, and how a user's
// role, group and organization names map to them.
type directory struct {
	connector.Directory
	// roles is the role source ID by realm role name, and clientRoles by
	// client and role name.
	roles       map[string]string
	clientRoles map[string]map[string]string
	// groups is what belonging to a group grants, by its path.
	groups map[string]groupGrant
	// members is the organizations of each username.
	members map[string][]string
}

type groupGrant struct {
	// organization is the top-level group's ID, when groups are the
	// organizations.
	organization string
	// roles are the role source IDs of the group and of its parents, which
	// its members inherit.
	roles []string
}

// readDirectory reads the roles, groups and organizations of the export's
// files, leaving their users aside.
func readDirectory(ctx context.Context, files []string, opts ExportOptions) (*directory, error) {
	var realm realmDirectory
	for _, path := range files {
		f, err := storage.Open(ctx, path)
		if err != nil {
			return nil, err
		}
		err = readRealmSettings(f, &realm)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return newDirectory(realm, opts), nil
}

// readRealmSettings decodes into d what one export file says about the
// realm, going through its users one at a time without keeping them.
func readRealmSettings(r io.Reader, d *realmDirectory) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return fmt.Errorf("keycloak: realm export must be a single realm object; export one realm with `kc.sh export --realm <name>`")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("keycloak: reading realm export: %w", err)
		}
		var into any
		switch keyTok {
		case "realm":
			into = &d.Realm
		case "roles":
			into = &d.Roles
		case "groups":
			into = &d.Groups
		case "organizations":
			into = &d.Organizations
		case keyUsers:
			if err := skipArray(dec); err != nil {
				return fmt.Errorf("keycloak: reading realm export: %w", err)
			}
			continue
		default:
			into = &json.RawMessage{}
		}
		if err := dec.Decode(into); err != nil {
			return fmt.Errorf("keycloak: reading realm export %q: %w", keyTok, err)
		}
	}
	return nil
}

func skipArray(dec *json.Decoder) error {
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return fmt.Errorf("\"users\" is not an array")
	}
	for dec.More() {
		if err := dec.Decode(&json.RawMessage{}); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func newDirectory(realm realmDirectory, opts ExportOptions) *directory {
	d := &directory{
		roles:       map[string]string{},
		clientRoles: map[string]map[string]string{},
		groups:      map[string]groupGrant{},
		members:     map[string][]string{},
	}

	builtin := []string{"default-roles-" + strings.ToLower(realm.Realm), "offline_access", "uma_authorization"}
	for _, r := range realm.Roles.Realm {
		if slices.Contains(builtin, r.Name) {
			continue
		}
		d.roles[r.Name] = r.ID
		d.Roles = append(d.Roles, cmf.Role{SourceID: r.ID, Name: r.Name, Description: r.Description})
	}
	if opts.ClientRoles {
		clients := make([]string, 0, len(realm.Roles.Client))
		for client := range realm.Roles.Client {
			if !slices.Contains(builtinClients, client) {
				clients = append(clients, client)
			}
		}
		slices.Sort(clients)
		for _, client := range clients {
			d.clientRoles[client] = map[string]string{}
			for _, r := range realm.Roles.Client[client] {
				d.clientRoles[client][r.Name] = r.ID
				// Two clients, or a client and the realm, may name a role alike.
				d.Roles = append(d.Roles, cmf.Role{SourceID: r.ID, Name: client + ":" + r.Name, Description: r.Description})
			}
		}
	}

	var walk func(g groupRepresentation, organization string, inherited []string)
	walk = func(g groupRepresentation, organization string, inherited []string) {
		roles := append(slices.Clone(inherited), d.roleIDs(g.RealmRoles, g.ClientRoles)...)
		d.groups[g.Path] = groupGrant{organization: organization, roles: roles}
		for _, sub := range g.SubGroups {
			walk(sub, organization, roles)
		}
	}
	for _, g := range realm.Groups {
		organization := ""
		if opts.GroupsAsOrganizations {
			organization = g.ID
			d.Organizations = append(d.Organizations, cmf.Organization{
				SourceID: g.ID, Name: g.Name, DisplayName: g.Name, Metadata: metadata(g.Attributes),
			})
		}
		walk(g, organization, nil)
	}

	if !opts.GroupsAsOrganizations {
		for _, o := range realm.Organizations {
			md := metadata(o.Attributes)
			if len(o.Domains) > 0 {
				if md == nil {
					md = map[string]any{}
				}
				domains := make([]string, len(o.Domains))
				for i, dom := range o.Domains {
					domains[i] = dom.Name
				}
				md["domains"] = domains
			}
			name := o.Alias
			if name == "" {
				name = o.Name
			}
			d.Organizations = append(d.Organizations, cmf.Organization{SourceID: o.ID, Name: name, DisplayName: o.Name, Metadata: md})
			for _, m := range o.Members {
				username := strings.ToLower(m.Username)
				d.members[username] = append(d.members[username], o.ID)
			}
		}
	}
	return d
}

// metadata turns attributes into metadata, a single value as itself.
func metadata(attributes map[string][]string) map[string]any {
	if len(attributes) == 0 {
		return nil
	}
	md := make(map[string]any, len(attributes))
	for k, vs := range attributes {
		if len(vs) == 1 {
			md[k] = vs[0]
		} else {
			md[k] = vs
		}
	}
	return md
}

// roleIDs are the source IDs of the exported roles among the named ones.
func (d *directory) roleIDs(realm []string, client map[string][]string) []string {
	var ids []string
	for _, name := range realm {
		if id, ok := d.roles[name]; ok {
			ids = append(ids, id)
		}
	}
	clients := make([]string, 0, len(client))
	for c := range client {
		clients = append(clients, c)
	}
	slices.Sort(clients)
	for _, c := range clients {
		for _, name := range client[c] {
			if id, ok := d.clientRoles[c][name]; ok {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// apply sets u's global roles and memberships from what rep says it has.
// A role the user gets from a group is one of its roles in the organization
// the group is in, and a global role when the group is in none.
func (d *directory) apply(u *cmf.User, rep userRepresentation) {
	if d == nil {
		return
	}
	global := d.roleIDs(rep.RealmRoles, rep.ClientRoles)
	orgRoles := map[string][]string{}
	for _, id := range d.members[strings.ToLower(rep.Username)] {
		orgRoles[id] = nil
	}
	for _, path := range rep.Groups {
		g := d.groups[path]
		if g.organization == "" {
			global = append(global, g.roles...)
			continue
		}
		orgRoles[g.organization] = append(orgRoles[g.organization], g.roles...)
	}
	u.GlobalRoles = unique(global)
	orgs := make([]string, 0, len(orgRoles))
	for id := range orgRoles {
		orgs = append(orgs, id)
	}
	slices.Sort(orgs)
	for _, id := range orgs {
		u.Memberships = append(u.Memberships, cmf.Membership{Organization: id, Roles: unique(orgRoles[id])})
	}
}

func unique(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
