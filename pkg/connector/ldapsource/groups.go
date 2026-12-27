package ldapsource

import (
	"context"
	"slices"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/go-ldap/ldap/v3"
)

// groupAttributes are what is read of a group.
var groupAttributes = append([]string{"cn", "description", "member", "uniqueMember", "memberUid", "gidNumber"}, idAttributes...)

// groupIndex is the directory's groups, and who belongs to them.
type groupIndex struct {
	directory connector.Directory
	// byMember is the group IDs by member DN, byUID by memberUid, and byGID
	// by the gidNumber of posix groups, a user's primary group.
	byMember, byUID, byGID map[string][]string
	// ids is each group's ID by its normalized DN, and dns by the DN as the
	// directory wrote it.
	ids, dns map[string]string
}

// normalDN compares DNs the way a directory does, ignoring case and the
// spaces around separators.
func normalDN(dn string) string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return strings.ToLower(dn)
	}
	return strings.ToLower(parsed.String())
}

func readGroups(ctx context.Context, conn searcher, opts ExportOptions) (*groupIndex, error) {
	base, filter := opts.GroupBaseDN, opts.GroupFilter
	if base == "" {
		base = opts.BaseDN
	}
	if filter == "" {
		filter = DefaultGroupFilter
	}
	g := &groupIndex{
		byMember: map[string][]string{}, byUID: map[string][]string{}, byGID: map[string][]string{}, ids: map[string]string{}, dns: map[string]string{},
	}
	pager := newPager(conn, base, filter, groupAttributes)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		page, err := pager.next()
		if err != nil {
			return nil, err
		}
		for _, e := range page {
			g.add(e, opts.GroupsAs)
		}
		if pager.done {
			return g, nil
		}
	}
}

func (g *groupIndex) add(e *ldap.Entry, as string) {
	id, name, description := entryID(e), value(e, "cn"), value(e, "description")
	if name == "" {
		name = e.DN
	}
	g.ids[normalDN(e.DN)] = id
	g.dns[e.DN] = id
	if as == GroupsAsRoles {
		g.directory.Roles = append(g.directory.Roles, cmf.Role{SourceID: id, Name: name, Description: description})
	} else {
		org := cmf.Organization{SourceID: id, Name: name, DisplayName: name}
		if description != "" {
			org.Metadata = map[string]any{"description": description}
		}
		g.directory.Organizations = append(g.directory.Organizations, org)
	}
	for _, attribute := range []string{"member", "uniqueMember"} {
		for _, dn := range values(e, attribute) {
			key := normalDN(dn)
			g.byMember[key] = append(g.byMember[key], id)
		}
	}
	for _, uid := range values(e, "memberUid") {
		g.byUID[uid] = append(g.byUID[uid], id)
	}
	if gid := value(e, "gidNumber"); gid != "" {
		g.byGID[gid] = append(g.byGID[gid], id)
	}
}

// of returns the IDs of the groups of the user at dn.
func (g *groupIndex) of(dn string, a account) []string {
	ids := slices.Clone(g.byMember[normalDN(dn)])
	if a.uid != "" {
		ids = append(ids, g.byUID[a.uid]...)
	}
	if a.gid != "" {
		ids = append(ids, g.byGID[a.gid]...)
	}
	for _, group := range a.memberOf {
		if id, ok := g.ids[normalDN(group)]; ok {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}
