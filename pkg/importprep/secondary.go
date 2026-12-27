package importprep

import (
	"fmt"
	"maps"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/strategy"
)

// The app_metadata keys identity.secondary's metadata keeps addresses under.
const (
	keySecondaryEmails = "secondary_emails"
	keySecondaryPhones = "secondary_phones"
)

// SecondaryProblems reports u's identifiers m doesn't decide about for target
// caps: more than one email or phone with no identity.secondary.
func SecondaryProblems(u cmf.User, m mapping.Mapping) []connector.Problem {
	if m.Strategies[strategy.IdentitySecondary].Strategy != "" || !connector.HasSecondaryIdentifiers(u) {
		return nil
	}
	return []connector.Problem{{
		SourceID: u.SourceID, Field: "identifiers",
		Rule: fmt.Sprintf("more than one email or phone: set strategies.%s in mapping.yaml (%s, %s or %s)",
			strategy.IdentitySecondary, strategy.SecondaryIdentifier, strategy.SecondaryMetadata, strategy.SecondaryDrop),
	}}
}

// FilterProblems removes the not-a-login problems identity.secondary's
// metadata or drop has decided about.
func FilterProblems(problems []connector.Problem, m mapping.Mapping) []connector.Problem {
	switch m.Strategies[strategy.IdentitySecondary].Strategy {
	case strategy.SecondaryMetadata, strategy.SecondaryDrop:
	default:
		return problems
	}
	kept := problems[:0:0]
	for _, p := range problems {
		if !strings.HasPrefix(p.Rule, connector.NotALoginRule) {
			kept = append(kept, p)
		}
	}
	return kept
}

// checkSecondary rejects identity.secondary's identifier on a target that
// can't log a user in with several.
func checkSecondary(m mapping.Mapping, target connector.TargetConnector) error {
	if m.Strategies[strategy.IdentitySecondary].Strategy != strategy.SecondaryIdentifier {
		return nil
	}
	if target.Capabilities().LoginIdentifiers[cmf.IdentifierEmail] != connector.AnyNumber {
		return fmt.Errorf("mapping: strategies: %s: %s: %s logs a user in with one email and one phone at most",
			strategy.IdentitySecondary, strategy.SecondaryIdentifier, target.Name())
	}
	return nil
}

// secondary applies identity.secondary's metadata and drop to users: only the
// first email and phone, the primary ones, stay identifiers.
func (a *Applier) secondary(users []cmf.User) {
	how := a.set.Builtin(strategy.IdentitySecondary)
	if how != strategy.SecondaryMetadata && how != strategy.SecondaryDrop {
		return
	}
	for i := range users {
		u := &users[i]
		if !connector.HasSecondaryIdentifiers(*u) {
			continue
		}
		moved := map[string]any{}
		trim := func(kind cmf.Identifier, key string, cs []cmf.Contact) []cmf.Contact {
			if len(cs) < 2 {
				return cs
			}
			var others []string
			for _, c := range cs[1:] {
				if c.Value != cs[0].Value {
					others = append(others, c.Value)
					a.secondaryDropped = append(a.secondaryDropped, connector.DroppedIdentifier{SourceID: u.SourceID, Kind: string(kind), Value: c.Value})
				}
			}
			if len(others) > 0 {
				moved[key] = others
			}
			return cs[:1]
		}
		u.Emails = trim(cmf.IdentifierEmail, keySecondaryEmails, primaryOrder(u.Emails))
		u.Phones = trim(cmf.IdentifierPhone, keySecondaryPhones, primaryOrder(u.Phones))
		if how == strategy.SecondaryMetadata && len(moved) > 0 {
			md := maps.Clone(u.AppMetadata)
			if md == nil {
				md = map[string]any{}
			}
			maps.Copy(md, moved)
			u.AppMetadata = md
		}
	}
}

// primaryOrder returns cs with the one flagged primary first.
func primaryOrder(cs []cmf.Contact) []cmf.Contact {
	for i, c := range cs {
		if c.Primary && i > 0 {
			out := append([]cmf.Contact{c}, cs[:i]...)
			return append(out, cs[i+1:]...)
		}
	}
	return cs
}

// CountLogins has the Reader note which identifiers of the users it hands out
// a target carrying limits doesn't log them in with, for ReportLogins.
func (r *Reader) CountLogins(limits map[cmf.Identifier]int) {
	r.limits, r.uncarried = limits, map[string][]connector.DroppedIdentifier{}
}

func (r *Reader) note(u cmf.User) {
	if r.uncarried == nil {
		return
	}
	if left := connector.Uncarried(u, r.limits); len(left) > 0 {
		r.uncarried[u.SourceID] = left
	}
}

// ReportLogins adds to report the identifiers the imported users can't log in
// with: those identity.secondary moved or dropped, and those the target
// doesn't carry as logins.
func (r *Reader) ReportLogins(report *connector.ImportReport) {
	left := map[string][]connector.DroppedIdentifier{}
	if r.a != nil {
		for _, d := range r.a.secondaryDropped {
			left[d.SourceID] = append(left[d.SourceID], d)
		}
	}
	for id, d := range r.uncarried {
		left[id] = append(left[id], d...)
	}
	for _, id := range report.Succeeded {
		report.DroppedIdentifiers = append(report.DroppedIdentifiers, left[id]...)
	}
}
