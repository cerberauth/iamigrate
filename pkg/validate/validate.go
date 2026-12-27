// Package validate holds the offline checks on a CMF user that don't depend
// on which target it's headed for, shared by the validate command and the
// job runner.
package validate

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
)

// CheckUser reports the problems with u that a target's Capabilities alone
// reveal: a password hash algorithm or a portable MFA factor type it can't
// import. A password that isn't portable is no problem, whatever its
// algorithm: see NeedsReset.
func CheckUser(u cmf.User, caps connector.Capabilities) []connector.Problem {
	var problems []connector.Problem
	check := func(field string, password *cmf.Password, factors []cmf.MFAFactor) {
		if password != nil && password.Portable && !caps.NoPasswords && !caps.SupportsAlgorithm(password.Algorithm) {
			problems = append(problems, connector.Problem{
				SourceID: u.SourceID, Field: field + "password.algorithm",
				Rule: "unsupported by target", Value: string(password.Algorithm),
			})
		}
		for _, f := range factors {
			if f.Portable && !caps.SupportsMFAType(f.Type) {
				problems = append(problems, connector.Problem{
					SourceID: u.SourceID, Field: field + "mfa_factors.type",
					Rule: "unsupported by target", Value: string(f.Type),
				})
			}
		}
	}
	check("", u.Password, u.MFAFactors)
	if caps.SupportsLinkedIdentities {
		for _, l := range u.LinkedIdentities {
			check("linked_identities.", l.Password, l.MFAFactors)
		}
	}
	return problems
}

// NeedsReset reports whether u has a password that isn't portable, which an
// import leaves out for the user to reset.
func NeedsReset(u cmf.User, caps connector.Capabilities) bool {
	notPortable := func(p *cmf.Password) bool { return p != nil && !p.Portable }
	return notPortable(u.Password) || caps.SupportsLinkedIdentities &&
		slices.ContainsFunc(u.LinkedIdentities, func(l cmf.LinkedIdentity) bool { return notPortable(l.Password) })
}

// DupTracker flags emails, usernames, and phones reused across more than
// one user within the same CMF file -- a target-agnostic check, since a
// duplicate breaks uniqueness in any target, per issue #57's "Both"
// checks.
type DupTracker struct {
	emails    map[string]string
	usernames map[string]string
	phones    map[string]string
	federated map[string]string
}

// NewDupTracker returns an empty DupTracker.
func NewDupTracker() *DupTracker {
	return &DupTracker{
		emails:    map[string]string{},
		usernames: map[string]string{},
		phones:    map[string]string{},
		federated: map[string]string{},
	}
}

// Check records u's identifiers, and reports those already seen on an
// earlier user.
func (d *DupTracker) Check(u cmf.User) []connector.Problem {
	var problems []connector.Problem
	for _, e := range u.Emails {
		key := strings.ToLower(e.Value)
		if first, ok := d.emails[key]; ok {
			problems = append(problems, connector.Problem{
				SourceID: u.SourceID, Field: "emails",
				Rule: fmt.Sprintf("duplicate of %s within file", first), Value: e.Value,
			})
		} else {
			d.emails[key] = u.SourceID
		}
	}
	if u.Username != "" {
		if first, ok := d.usernames[u.Username]; ok {
			problems = append(problems, connector.Problem{
				SourceID: u.SourceID, Field: "username",
				Rule: fmt.Sprintf("duplicate of %s within file", first), Value: u.Username,
			})
		} else {
			d.usernames[u.Username] = u.SourceID
		}
	}
	for _, p := range u.Phones {
		if first, ok := d.phones[p.Value]; ok {
			problems = append(problems, connector.Problem{
				SourceID: u.SourceID, Field: "phones",
				Rule: fmt.Sprintf("duplicate of %s within file", first), Value: p.Value,
			})
		} else {
			d.phones[p.Value] = u.SourceID
		}
	}
	return append(problems, d.checkLinked(u)...)
}

// checkLinked reports the identifiers and federated identities of u's linked
// identities that another user already has. A linked identity sharing one
// with its own account is no problem.
func (d *DupTracker) checkLinked(u cmf.User) []connector.Problem {
	var problems []connector.Problem
	seen := func(m map[string]string, field, key, value string) {
		first, ok := m[key]
		if !ok {
			m[key] = u.SourceID
			return
		}
		if first != u.SourceID {
			problems = append(problems, connector.Problem{
				SourceID: u.SourceID, Field: field,
				Rule: fmt.Sprintf("duplicate of %s within file", first), Value: value,
			})
		}
	}
	for _, l := range u.LinkedIdentities {
		if l.Kind == cmf.LinkFederated {
			seen(d.federated, "linked_identities.subject", l.Provider+"\x00"+l.Subject, l.Provider+":"+l.Subject)
			continue
		}
		for _, e := range l.Emails {
			seen(d.emails, "linked_identities.emails", strings.ToLower(e.Value), e.Value)
		}
		for _, p := range l.Phones {
			seen(d.phones, "linked_identities.phones", p.Value, p.Value)
		}
		if l.Username != "" {
			seen(d.usernames, "linked_identities.username", l.Username, l.Username)
		}
	}
	return problems
}

// DirectoryChecker checks users' memberships and global roles against the
// organizations and roles exported with them, and against a target that
// must take them.
type DirectoryChecker struct {
	caps  connector.Capabilities
	orgs  map[string]bool
	roles map[string]bool
}

// NewDirectoryChecker returns a DirectoryChecker over orgs and roles (those
// of organizations.cmf.jsonl and roles.cmf.jsonl, nil when absent) for a
// target with caps, and the problems with orgs themselves: names used by
// more than one organization, which a target matching them by name merges.
func NewDirectoryChecker(orgs []cmf.Organization, roles []cmf.Role, caps connector.Capabilities) (*DirectoryChecker, []connector.Problem) {
	d := &DirectoryChecker{caps: caps, orgs: map[string]bool{}, roles: map[string]bool{}}
	var problems []connector.Problem
	names := map[string]string{}
	for _, o := range orgs {
		d.orgs[o.SourceID] = true
		key := strings.ToLower(o.Name)
		if first, ok := names[key]; ok {
			problems = append(problems, connector.Problem{
				SourceID: o.SourceID, Field: "organizations.name",
				Rule: fmt.Sprintf("duplicate of organization %s", first), Value: o.Name,
			})
			continue
		}
		names[key] = o.SourceID
	}
	for _, r := range roles {
		d.roles[r.SourceID] = true
	}
	return d, problems
}

// Check reports the memberships and roles of u naming an organization or a
// role that isn't exported, and those the target can't take.
func (d *DirectoryChecker) Check(u cmf.User) []connector.Problem {
	var problems []connector.Problem
	add := func(field, rule, value string) {
		problems = append(problems, connector.Problem{SourceID: u.SourceID, Field: field, Rule: rule, Value: value})
	}
	checkRoles := func(field string, roles []string) {
		for _, r := range roles {
			if !d.roles[r] {
				add(field, "unknown role", r)
			}
		}
		if len(roles) > 0 && !d.caps.SupportsRoles {
			add(field, "roles unsupported by target", strings.Join(roles, ","))
		}
	}
	for _, m := range u.Memberships {
		if !d.orgs[m.Organization] {
			add("memberships.organization", "unknown organization", m.Organization)
		}
		if !d.caps.SupportsOrgs {
			add("memberships.organization", "organizations unsupported by target", m.Organization)
		}
		checkRoles("memberships.roles", m.Roles)
	}
	checkRoles("global_roles", u.GlobalRoles)
	return problems
}
