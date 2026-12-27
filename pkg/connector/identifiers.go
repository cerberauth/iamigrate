package connector

import (
	"slices"

	"github.com/cerberauth/iamigrate/pkg/cmf"
)

// AnyNumber is a Capabilities.LoginIdentifiers count without a limit.
const AnyNumber = -1

// NotALoginRule starts the Problem.Rule of an identifier a target carries
// but no one can log in with.
const NotALoginRule = "not a login on the target: "

// Uncarried lists the identifiers of u that a target carrying limits of each
// kind (see Capabilities.LoginIdentifiers) doesn't let them log in with. A
// phone that is the user's only identifier, or their primary one, is their
// login whatever the limit.
func Uncarried(u cmf.User, limits map[cmf.Identifier]int) []DroppedIdentifier {
	if limits == nil {
		return nil
	}
	var out []DroppedIdentifier
	drop := func(kind cmf.Identifier, value string) {
		out = append(out, DroppedIdentifier{SourceID: u.SourceID, Kind: string(kind), Value: value})
	}
	beyond := func(kind cmf.Identifier, cs []cmf.Contact, limit int) {
		if limit == AnyNumber {
			return
		}
		for i, c := range cs {
			if i >= limit {
				drop(kind, c.Value)
			}
		}
	}
	beyond(cmf.IdentifierEmail, u.Emails, limits[cmf.IdentifierEmail])

	phones := limits[cmf.IdentifierPhone]
	if phones == 0 && len(u.Phones) > 0 && (u.Login == cmf.IdentifierPhone || (len(u.Emails) == 0 && u.Username == "")) {
		phones = 1
	}
	beyond(cmf.IdentifierPhone, u.Phones, phones)

	if u.Username != "" && limits[cmf.IdentifierUsername] == 0 {
		drop(cmf.IdentifierUsername, u.Username)
	}
	return out
}

// HasSecondaryIdentifiers reports whether u has more than one email or more
// than one phone.
func HasSecondaryIdentifiers(u cmf.User) bool {
	distinct := func(cs []cmf.Contact) int {
		var seen []string
		for _, c := range cs {
			if !slices.Contains(seen, c.Value) {
				seen = append(seen, c.Value)
			}
		}
		return len(seen)
	}
	return distinct(u.Emails) > 1 || distinct(u.Phones) > 1
}
