package importprep

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/ids"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/strategy"
)

// linkedRule is why a user's local linked identities stop an import.
var linkedRule = fmt.Sprintf("the target can't attach a second credential: set strategies.%s in mapping.yaml (%s or %s)",
	strategy.IdentityLinked, strategy.LinkedPrimaryPassword, strategy.LinkedSplit)

// maxListedUsers is how many users CheckLinked names.
const maxListedUsers = 20

// WithTarget tells the Applier the name of its target, whose user IDs the
// identity.linked strategy's split derives new ones from.
func WithTarget(name string) Option {
	return func(a *Applier) { a.target = name }
}

// WithNativeLinking tells the Applier its target attaches linked identities
// itself, so identity.linked is ignored.
func WithNativeLinking() Option {
	return func(a *Applier) { a.nativeLinking = true }
}

// LinkedProblem reports u's local linked identities when the target can't
// attach them and m doesn't say what to do with them.
func LinkedProblem(u cmf.User, m mapping.Mapping, caps connector.Capabilities) (connector.Problem, bool) {
	if caps.SupportsLinkedIdentities || m.Strategies[strategy.IdentityLinked].Strategy != "" || !HasLocalLinks(u) {
		return connector.Problem{}, false
	}
	return connector.Problem{SourceID: u.SourceID, Field: "linked_identities", Rule: linkedRule}, true
}

// CheckLinked fails, before anything is imported, when users of r have local
// linked identities the target can't attach and m has no identity.linked.
func CheckLinked(r *cmf.Reader, m mapping.Mapping, caps connector.Capabilities) error {
	if caps.SupportsLinkedIdentities || m.Strategies[strategy.IdentityLinked].Strategy != "" {
		return nil
	}
	var listed []string
	n := 0
	for {
		u, err := r.ReadUser()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if !HasLocalLinks(u) {
			continue
		}
		if n++; len(listed) < maxListedUsers {
			listed = append(listed, u.SourceID)
		}
	}
	if n == 0 {
		return nil
	}
	list := strings.Join(listed, ", ")
	if n > len(listed) {
		list += fmt.Sprintf(" and %d more", n-len(listed))
	}
	return fmt.Errorf("%d user(s) have local linked identities (%s): %s", n, list, linkedRule)
}

// linked applies identity.linked to users.
func (a *Applier) linked(users []cmf.User) []cmf.User {
	if a.nativeLinking {
		return users
	}
	switch a.set.Builtin(strategy.IdentityLinked) {
	case strategy.LinkedPrimaryPassword, strategy.Lazy:
		// With lazy, only the users with no linked password to check are left.
		for i, u := range users {
			merged, resets, dropped := MergeLinked(u, a.set.Configured(strategy.IdentitySecondary))
			users[i] = merged
			a.resets = append(a.resets, resets...)
			a.droppedIdentifiers = append(a.droppedIdentifiers, dropped...)
		}
		return users
	case strategy.LinkedSplit:
		out := make([]cmf.User, 0, len(users))
		for _, u := range users {
			out = append(out, SplitLinked(u, a.target)...)
		}
		return out
	}
	return users
}

// Imported returns the users an import under m creates for u on target, for
// validate to hold those against the target: u, with what identity.linked
// makes of its local linked identities.
func Imported(u cmf.User, m mapping.Mapping, target string, caps connector.Capabilities) []cmf.User {
	if caps.SupportsLinkedIdentities {
		return []cmf.User{u}
	}
	switch m.Strategies[strategy.IdentityLinked].Strategy {
	case strategy.LinkedPrimaryPassword, strategy.Lazy:
		merged, _, _ := MergeLinked(u, m.Strategies[strategy.IdentitySecondary].Strategy != "")
		return []cmf.User{merged}
	case strategy.LinkedSplit:
		return SplitLinked(u, target)
	}
	return []cmf.User{u}
}

// Report adds to report, once it lists the users that succeeded, what
// preparing the users decided: those skipped, and what identity.linked left
// to reset or dropped of the imported ones.
func (r *Reader) Report(report *connector.ImportReport) {
	report.Skipped = append(report.Skipped, r.skipped...)
	if r.a == nil {
		return
	}
	imported := make(map[string]bool, len(report.Succeeded))
	for _, id := range report.Succeeded {
		imported[id] = true
	}
	for _, e := range r.skipped {
		// Not imported, but the target creates them at their first sign-in.
		if e.Code == connector.MigratesCode {
			imported[e.SourceID] = true
		}
	}
	for _, p := range r.a.resets {
		if !imported[p.SourceID] {
			continue
		}
		report.LinkedPasswordResets = append(report.LinkedPasswordResets, p)
		if !slices.Contains(report.RequiresPasswordReset, p.SourceID) {
			report.RequiresPasswordReset = append(report.RequiresPasswordReset, p.SourceID)
		}
	}
	for _, d := range r.a.droppedIdentifiers {
		if imported[d.SourceID] {
			report.DroppedIdentifiers = append(report.DroppedIdentifiers, d)
		}
	}
	for _, e := range r.a.verifiers {
		if id := report.TargetIDs[e.SourceID]; id != "" {
			e.TargetID = id
		}
		report.Verifiers = append(report.Verifiers, e)
	}
}

// keyLinkedTo is the app_metadata key a split linked identity's user names
// its account by.
const keyLinkedTo = "linked_to"

// HasLocalLinks reports whether u has a local linked identity.
func HasLocalLinks(u cmf.User) bool {
	return slices.ContainsFunc(u.LinkedIdentities, func(l cmf.LinkedIdentity) bool { return l.Kind == cmf.LinkLocal })
}

// MergeLinked is identity.linked's primary_password: u keeps its own
// password, and takes over the identifiers of its local linked identities
// that it has none of the kind of, or, with all, every email and phone, for
// identity.secondary to decide about. Those it can't take are returned as
// dropped, and the identifier of each linked password, which stops working,
// as to reset.
func MergeLinked(u cmf.User, all bool) (cmf.User, []connector.PendingReset, []connector.DroppedIdentifier) {
	var resets []connector.PendingReset
	var dropped []connector.DroppedIdentifier
	var kept []cmf.LinkedIdentity
	for _, l := range u.LinkedIdentities {
		if l.Kind != cmf.LinkLocal {
			kept = append(kept, l)
			continue
		}
		if l.Password != nil {
			resets = append(resets, connector.PendingReset{SourceID: u.SourceID, Identifier: identifierOf(l)})
		}
		drop := func(kind cmf.Identifier, value string) {
			dropped = append(dropped, connector.DroppedIdentifier{SourceID: u.SourceID, Kind: string(kind), Value: value})
		}
		for _, e := range l.Emails {
			switch {
			case len(u.Emails) == 0:
				u.Emails = []cmf.Contact{e}
			case hasContact(u.Emails, e.Value):
			case all:
				u.Emails = appendSecondary(u.Emails, e)
			default:
				drop(cmf.IdentifierEmail, e.Value)
			}
		}
		for _, p := range l.Phones {
			switch {
			case len(u.Phones) == 0:
				u.Phones = []cmf.Contact{p}
			case hasContact(u.Phones, p.Value):
			case all:
				u.Phones = appendSecondary(u.Phones, p)
			default:
				drop(cmf.IdentifierPhone, p.Value)
			}
		}
		switch {
		case l.Username == "" || l.Username == u.Username:
		case u.Username == "":
			u.Username = l.Username
		default:
			drop(cmf.IdentifierUsername, l.Username)
		}
	}
	u.LinkedIdentities = kept
	return u, resets, dropped
}

// SplitLinked is identity.linked's split: u without its local linked
// identities, followed by a user for each, whose ID on target derives from
// u's and whose app_metadata.linked_to names it, to merge them later.
func SplitLinked(u cmf.User, target string) []cmf.User {
	if !HasLocalLinks(u) {
		return []cmf.User{u}
	}
	var kept []cmf.LinkedIdentity
	var split []cmf.User
	for _, l := range u.LinkedIdentities {
		if l.Kind != cmf.LinkLocal {
			kept = append(kept, l)
			continue
		}
		n := len(split) + 1
		s := cmf.User{
			CMFVersion: u.CMFVersion, SourceID: splitSourceID(u, l, n),
			Emails: l.Emails, Phones: l.Phones, Username: l.Username,
			Password: l.Password, MFAFactors: l.MFAFactors,
			Profile: u.Profile, Blocked: u.Blocked, Provenance: u.Provenance,
			AppMetadata: map[string]any{keyLinkedTo: u.TargetID(target)},
		}
		if target != "" {
			s.TargetIDs = map[string]string{target: ids.Linked(u.TargetID(target), n)}
		}
		split = append(split, s)
	}
	u.LinkedIdentities = kept
	return append([]cmf.User{u}, split...)
}

// SplitSourceIDs returns u's split users by source ID, as SplitLinked makes
// them for target.
func SplitSourceIDs(u cmf.User, target string) []cmf.User {
	if !HasLocalLinks(u) {
		return nil
	}
	return SplitLinked(u, target)[1:]
}

func splitSourceID(u cmf.User, l cmf.LinkedIdentity, n int) string {
	if l.SourceID != "" && l.SourceID != u.SourceID {
		return l.SourceID
	}
	return u.SourceID + "_linked_" + strconv.Itoa(n)
}

func identifierOf(l cmf.LinkedIdentity) string {
	var all []string
	for _, e := range l.Emails {
		all = append(all, e.Value)
	}
	for _, p := range l.Phones {
		all = append(all, p.Value)
	}
	if l.Username != "" {
		all = append(all, l.Username)
	}
	return strings.Join(all, ", ")
}

// appendSecondary returns cs, left as it is, followed by c as a contact that
// isn't the primary one.
func appendSecondary(cs []cmf.Contact, c cmf.Contact) []cmf.Contact {
	c.Primary = false
	return append(slices.Clip(cs), c)
}

func hasContact(cs []cmf.Contact, v string) bool {
	return slices.ContainsFunc(cs, func(c cmf.Contact) bool { return strings.EqualFold(c.Value, v) })
}
