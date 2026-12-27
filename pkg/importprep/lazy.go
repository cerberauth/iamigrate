package importprep

import (
	"fmt"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/strategy"
)

// WithCapabilities tells the Applier what its target takes, for the lazy
// strategies.
func WithCapabilities(caps connector.Capabilities) Option {
	return func(a *Applier) { a.caps = caps }
}

func lazyHashes(m mapping.Mapping) bool {
	return m.Strategies[strategy.HashTranslate].Strategy == strategy.Lazy
}

func lazyLinked(m mapping.Mapping) bool {
	return m.Strategies[strategy.IdentityLinked].Strategy == strategy.Lazy
}

// ValidationCaps returns the capabilities validate holds users against under
// m: with hash.translate's lazy, a hash the target can't import is no problem.
func ValidationCaps(m mapping.Mapping, caps connector.Capabilities) connector.Capabilities {
	if lazyHashes(m) {
		caps.NoPasswords = true
	}
	return caps
}

// checkLazy reports lazy strategies on a target with no login hook for them.
func checkLazy(m mapping.Mapping, target connector.TargetConnector) error {
	caps := target.Capabilities()
	name := ""
	switch {
	case lazyHashes(m):
		name = strategy.HashTranslate
	case lazyLinked(m) && !caps.SupportsLinkedIdentities:
		name = strategy.IdentityLinked
	default:
		return nil
	}
	if caps.LazyMigration == "" {
		return fmt.Errorf("mapping: strategies: %s: %s: %s has no login hook to check passwords with",
			name, strategy.Lazy, target.Name())
	}
	// A linked password alone can't be checked there: the hook isn't called
	// for a user the target already has.
	if name == strategy.IdentityLinked && caps.LazyMigration == connector.LazyOnSignIn {
		return fmt.Errorf("mapping: strategies: %s: %s needs %s: %s too on %s",
			name, strategy.Lazy, strategy.HashTranslate, strategy.Lazy, target.Name())
	}
	return nil
}

// lazy puts in the verifier table the accounts with a password to check at
// sign-in: one the target can't import (hash.translate), or linked ones it
// can't attach (identity.linked). Such a user is imported without a password,
// or not at all for a target creating it at sign-in.
func (a *Applier) lazy(users []cmf.User) ([]cmf.User, []connector.ImportError) {
	if !a.lazyHashes && !a.lazyLinked {
		return users, nil
	}
	kept := users[:0:0]
	var skipped []connector.ImportError
	for _, u := range users {
		unsupported := a.lazyHashes && u.Password != nil && u.Password.Portable &&
			(a.caps.NoPasswords || !a.caps.SupportsAlgorithm(u.Password.Algorithm))
		linked := a.lazyLinked && !a.nativeLinking && hasLinkedPassword(u)
		if !unsupported && !linked {
			kept = append(kept, u)
			continue
		}

		entry := connector.VerifierEntry{SourceID: u.SourceID, TargetID: u.TargetID(a.target), Profile: verifierProfile(u)}
		add := func(emails, phones []cmf.Contact, username string, p *cmf.Password) {
			for _, c := range emails {
				entry.Identifiers = append(entry.Identifiers, c.Value)
			}
			for _, c := range phones {
				entry.Identifiers = append(entry.Identifiers, c.Value)
			}
			if username != "" {
				entry.Identifiers = append(entry.Identifiers, username)
			}
			if p != nil && p.Portable {
				entry.Passwords = append(entry.Passwords, *p)
			}
		}
		add(u.Emails, u.Phones, u.Username, u.Password)
		if linked {
			for _, l := range u.LinkedIdentities {
				if l.Kind == cmf.LinkLocal {
					add(l.Emails, l.Phones, l.Username, l.Password)
				}
			}
			var dropped []connector.DroppedIdentifier
			u, _, dropped = MergeLinked(u, a.set.Configured(strategy.IdentitySecondary))
			a.droppedIdentifiers = append(a.droppedIdentifiers, dropped...)
		}
		a.verifiers = append(a.verifiers, entry)

		if a.caps.LazyMigration == connector.LazyOnSignIn {
			if a.nativeLinking {
				// There is no account yet to link them into.
				_, _, dropped := MergeLinked(u, false)
				a.droppedIdentifiers = append(a.droppedIdentifiers, dropped...)
			}
			skipped = append(skipped, connector.ImportError{
				SourceID: u.SourceID, Code: connector.MigratesCode,
				Message: "not imported: the target creates the user at their first sign-in, from the verifier table",
			})
			continue
		}
		u.Password, u.MigratePassword = nil, true
		kept = append(kept, u)
	}
	return kept, skipped
}

func hasLinkedPassword(u cmf.User) bool {
	for _, l := range u.LinkedIdentities {
		if l.Kind == cmf.LinkLocal && l.Password != nil && l.Password.Portable {
			return true
		}
	}
	return false
}

func verifierProfile(u cmf.User) connector.VerifierProfile {
	p := connector.VerifierProfile{
		Username: u.Username, GivenName: u.Profile.GivenName, FamilyName: u.Profile.FamilyName, Name: u.Profile.Name,
		Blocked: u.Blocked, AppMetadata: u.AppMetadata, UserMetadata: u.UserMetadata,
	}
	if len(u.Emails) > 0 {
		p.Email, p.EmailVerified = u.Emails[0].Value, u.Emails[0].Verified
	}
	if len(u.Phones) > 0 {
		p.Phone, p.PhoneVerified = u.Phones[0].Value, u.Phones[0].Verified
	}
	return p
}
