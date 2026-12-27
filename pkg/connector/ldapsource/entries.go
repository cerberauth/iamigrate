package ldapsource

import (
	"context"
	"encoding/hex"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/go-ldap/ldap/v3"
)

// The attributes a source field may name that aren't attributes.
const (
	// fieldDN is an entry's distinguished name.
	fieldDN = "dn"
	// fieldID is the entry's immutable ID, its DN when it has none.
	fieldID = "entry_id"
)

// columnDN is the record column tying a user back to their entry.
const columnDN = "ldap_dn"

// The CMF columns the source sets itself, rather than the flat mapping.
const (
	cmfPassword = "password"
	cmfPhone    = "phone"
)

// idAttributes are the immutable ID attributes of 389 Directory Server,
// OpenLDAP and Active Directory.
var idAttributes = []string{"entryUUID", "nsUniqueId", attrObjectGUID}

// accountAttributes are read besides the mapped ones.
var accountAttributes = append([]string{
	"uid", "cn", "displayName", "gidNumber", "memberOf", "pwdAccountLockedTime", "nsAccountLock",
}, idAttributes...)

// inetOrgPerson is the default mapping, by CMF column.
var inetOrgPerson = []mapping.FieldMapping{
	{Source: fieldID, CMF: "source_id"},
	{Source: "mail", CMF: "email"},
	{Source: "uid", CMF: "username"},
	{Source: "givenName", CMF: "given_name"},
	{Source: "sn", CMF: "family_name"},
	{Source: "preferredLanguage", CMF: "locale"},
	{Source: "telephoneNumber", CMF: cmfPhone},
	{Source: "mobile", CMF: cmfPhone},
	{Source: "userPassword", CMF: cmfPassword},
}

// account is what an entry says about a user besides its record.
type account struct {
	password string
	phones   []string
	uid, gid string
	name     string
	memberOf []string
	blocked  bool
	// principal is Active Directory's userPrincipalName.
	principal string
}

// entryRows turns the entries of the users' search into flat records, a page
// at a time.
type entryRows struct {
	ctx    context.Context
	pager  *pager
	groups *groupIndex
	roles  bool

	// mapping is what the flat record pipeline applies: the fields the source
	// doesn't set itself.
	mapping         mapping.Mapping
	sources         []string
	passwordSources []string
	phoneSources    []string

	page []*ldap.Entry
	// accounts are those of the records not finished yet, by DN.
	accounts map[string]account

	// activeDirectory reads accounts the way Active Directory keeps them,
	// and resets are the users it leaves to reset their password.
	activeDirectory bool
	resets          []string
}

// fields returns m's fields, completed with the inetOrgPerson defaults for
// the CMF columns they don't set.
func fields(m mapping.Mapping, defaults []mapping.FieldMapping) []mapping.FieldMapping {
	set := map[string]bool{}
	for _, f := range m.Fields {
		set[f.CMF] = true
	}
	out := slices.Clone(m.Fields)
	for _, f := range defaults {
		if !set[f.CMF] {
			out = append(out, f)
		}
	}
	return out
}

// userFilter is the filter selecting the users.
func userFilter(opts ExportOptions, activeDirectory bool) string {
	switch {
	case opts.Filter != "":
		return opts.Filter
	case activeDirectory:
		return DefaultActiveDirectoryFilter
	}
	return DefaultFilter
}

func newEntryRows(ctx context.Context, conn searcher, opts ExportOptions, groups *groupIndex, activeDirectory bool) *entryRows {
	r := &entryRows{
		ctx: ctx, groups: groups, roles: opts.GroupsAs == GroupsAsRoles,
		mapping: opts.Mapping, accounts: map[string]account{}, activeDirectory: activeDirectory,
	}
	r.mapping.Fields = nil
	attributes, defaults := slices.Clone(accountAttributes), inetOrgPerson
	if activeDirectory {
		attributes, defaults = slices.Clone(activeDirectoryAttributes), activeDirectoryFields
	}
	for _, f := range fields(opts.Mapping, defaults) {
		name, _ := attributeIndex(f.Source)
		if name != "" && name != fieldDN && name != fieldID {
			attributes = append(attributes, name)
		}
		switch f.CMF {
		case cmfPassword:
			r.passwordSources = append(r.passwordSources, f.Source)
		case cmfPhone:
			r.phoneSources = append(r.phoneSources, f.Source)
		default:
			r.mapping.Fields = append(r.mapping.Fields, f)
			if f.Source != "" {
				r.sources = append(r.sources, f.Source)
			}
		}
	}
	slices.Sort(attributes)
	r.pager = newPager(conn, opts.BaseDN, userFilter(opts, activeDirectory), slices.Compact(attributes))
	return r
}

// attributeIndex splits "mail.1" into the attribute and the value's index.
func attributeIndex(source string) (string, int) {
	if at := strings.LastIndex(source, "."); at > 0 {
		if i, err := strconv.Atoi(source[at+1:]); err == nil && i >= 0 {
			return source[:at], i
		}
	}
	return source, 0
}

// value is what a source field names in e, "" when it has none.
func value(e *ldap.Entry, source string) string {
	switch source {
	case "":
		return ""
	case fieldDN:
		return e.DN
	case fieldID:
		return entryID(e)
	}
	name, i := attributeIndex(source)
	raw := rawValues(e, name)
	if i >= len(raw) {
		return ""
	}
	return text(raw[i])
}

func rawValues(e *ldap.Entry, name string) [][]byte {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a.ByteValues
		}
	}
	return nil
}

func values(e *ldap.Entry, name string) []string {
	raw := rawValues(e, name)
	out := make([]string, len(raw))
	for i, v := range raw {
		out[i] = text(v)
	}
	return out
}

// text renders a value, a binary one as hex.
func text(v []byte) string {
	if utf8.Valid(v) {
		return string(v)
	}
	return hex.EncodeToString(v)
}

func entryID(e *ldap.Entry) string {
	for _, name := range idAttributes {
		if v := rawValues(e, name); len(v) > 0 {
			if name == attrObjectGUID {
				return guid(v[0])
			}
			return text(v[0])
		}
	}
	return e.DN
}

// Next implements flatfile.RowReader.
func (r *entryRows) Next() (map[string]string, error) {
	for len(r.page) == 0 {
		if err := r.ctx.Err(); err != nil {
			return nil, err
		}
		page, err := r.pager.next()
		if err != nil {
			return nil, err
		}
		if page == nil && r.pager.done {
			return nil, io.EOF
		}
		r.page = page
	}
	e := r.page[0]
	r.page = r.page[1:]

	row := map[string]string{columnDN: e.DN}
	for _, source := range r.sources {
		if v := value(e, source); v != "" {
			row[source] = v
		}
	}
	a := account{
		uid: value(e, "uid"), gid: value(e, "gidNumber"), memberOf: values(e, "memberOf"),
		blocked: value(e, "pwdAccountLockedTime") != "" || strings.EqualFold(value(e, "nsAccountLock"), "true"),
	}
	if r.activeDirectory {
		a.blocked, a.principal = accountLocked(e), value(e, attrPrincipalName)
	}
	if a.name = value(e, "displayName"); a.name == "" {
		a.name = value(e, "cn")
	}
	for _, source := range r.passwordSources {
		if a.password = value(e, source); a.password != "" {
			break
		}
	}
	for _, source := range r.phoneSources {
		if v := value(e, source); v != "" && !slices.Contains(a.phones, v) {
			a.phones = append(a.phones, v)
		}
	}
	r.accounts[e.DN] = a
	return row, nil
}

// finish completes the user mapped from a record with what its entry says.
func (r *entryRows) finish(u *cmf.User, _ map[string]string) {
	dn, _ := u.AppMetadata[columnDN].(string)
	delete(u.AppMetadata, columnDN)
	if len(u.AppMetadata) == 0 {
		u.AppMetadata = nil
	}
	a, ok := r.accounts[dn]
	if !ok {
		return
	}
	delete(r.accounts, dn)

	u.Password = password(a.password)
	for _, p := range a.phones {
		u.Phones = append(u.Phones, cmf.Contact{Value: p, Primary: len(u.Phones) == 0})
	}
	if u.Profile.Name == "" {
		u.Profile.Name = a.name
	}
	u.Blocked = u.Blocked || a.blocked
	if r.activeDirectory {
		principalName(u, a.principal)
		r.resets = append(r.resets, u.SourceID)
	}
	if r.groups == nil {
		return
	}
	for _, id := range r.groups.of(dn, a) {
		if r.roles {
			u.GlobalRoles = append(u.GlobalRoles, id)
		} else {
			u.Memberships = append(u.Memberships, cmf.Membership{Organization: id})
		}
	}
}

// password reads a userPassword value. One hashed in a way CMF can't carry is
// kept as not portable, so the user resets it; a value with no scheme is a
// cleartext password, which is never exported.
func password(v string) *cmf.Password {
	if v == "" {
		return nil
	}
	p, err := iamhash.Normalize(v, iamhash.Hint{})
	if err == nil {
		return &p
	}
	if !strings.HasPrefix(v, "{") {
		return nil
	}
	return &cmf.Password{Algorithm: cmf.AlgLDAP, Hash: cmf.HashValue{Value: v, Encoding: cmf.EncodingUTF8}}
}
