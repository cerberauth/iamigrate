package ldapsource

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/go-ldap/ldap/v3"
)

// ActiveDirectoryName is the Active Directory source's identifier, as used
// for --source.
const ActiveDirectoryName = "activedirectory"

// The filters used for Active Directory when none is given. objectCategory
// leaves the computer accounts out.
const (
	DefaultActiveDirectoryFilter      = "(&(objectCategory=person)(objectClass=user))"
	DefaultActiveDirectoryGroupFilter = "(objectClass=group)"
)

// matchingRuleInChain is LDAP_MATCHING_RULE_IN_CHAIN: a memberOf match through
// every level of nested groups.
const matchingRuleInChain = "1.2.840.113556.1.4.1941"

// userAccountControl flags.
const (
	flagAccountDisabled = 0x0002
	flagLockedOut       = 0x0010
)

// Attributes of Active Directory accounts.
const (
	attrObjectGUID      = "objectGUID"
	attrAccountControl  = "userAccountControl"
	attrComputedControl = "msDS-User-Account-Control-Computed"
	attrPrincipalName   = "userPrincipalName"
)

// keyPrincipalName is the app_metadata key holding a userPrincipalName that
// isn't the user's email.
const keyPrincipalName = "user_principal_name"

// NewActiveDirectory returns an Active Directory source connector: the LDAP
// one with Active Directory's attributes. unicodePwd is never returned over
// LDAP, so users are exported without a password.
func NewActiveDirectory() *Connector { return &Connector{activeDirectory: true} }

// activeDirectoryFields is the default mapping, by CMF column.
var activeDirectoryFields = []mapping.FieldMapping{
	{Source: fieldID, CMF: "source_id"},
	{Source: "mail", CMF: "email"},
	{Source: "sAMAccountName", CMF: "username"},
	{Source: "givenName", CMF: "given_name"},
	{Source: "sn", CMF: "family_name"},
	{Source: "preferredLanguage", CMF: "locale"},
	{Source: "telephoneNumber", CMF: cmfPhone},
	{Source: "mobile", CMF: cmfPhone},
}

var activeDirectoryAttributes = []string{
	"cn", "displayName", attrObjectGUID, attrAccountControl, attrComputedControl, attrPrincipalName,
}

// guid renders an objectGUID, whose first three parts Active Directory keeps
// little-endian.
func guid(b []byte) string {
	if len(b) != 16 {
		return text(b)
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%x-%x",
		b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8:10], b[10:])
}

// accountLocked reports whether userAccountControl, or its computed form,
// which alone tells of a lockout, says the account can't sign in.
func accountLocked(e *ldap.Entry) bool {
	for _, name := range []string{attrAccountControl, attrComputedControl} {
		flags, err := strconv.Atoi(value(e, name))
		if err == nil && flags&(flagAccountDisabled|flagLockedOut) != 0 {
			return true
		}
	}
	return false
}

// principalName gives u the userPrincipalName: as its email when it has none
// and it reads as one, else in app_metadata.
func principalName(u *cmf.User, upn string) {
	switch {
	case upn == "":
	case len(u.Emails) == 0 && strings.Contains(upn, "@"):
		u.Emails = []cmf.Contact{{Value: upn, Primary: true}}
	case len(u.Emails) > 0 && strings.EqualFold(u.Emails[0].Value, upn):
	default:
		if u.AppMetadata == nil {
			u.AppMetadata = map[string]any{}
		}
		u.AppMetadata[keyPrincipalName] = upn
	}
}

// resolveNested records, for each group, the users that are in it directly or
// through other groups.
func resolveNested(ctx context.Context, conn searcher, opts ExportOptions, userFilter string, g *groupIndex) error {
	// Membership is what the directory computes, not the groups' member lists.
	g.byMember = map[string][]string{}
	for dn, id := range g.dns {
		filter := fmt.Sprintf("(&%s(memberOf:%s:=%s))", userFilter, matchingRuleInChain, ldap.EscapeFilter(dn))
		pager := newPager(conn, opts.BaseDN, filter, []string{"1.1"})
		for !pager.done {
			if err := ctx.Err(); err != nil {
				return err
			}
			page, err := pager.next()
			if err != nil {
				return fmt.Errorf("members of %s: %w", dn, err)
			}
			for _, e := range page {
				key := normalDN(e.DN)
				g.byMember[key] = append(g.byMember[key], id)
			}
		}
	}
	return nil
}
