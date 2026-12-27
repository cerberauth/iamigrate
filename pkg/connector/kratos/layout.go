package kratos

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
)

// traitLayout is where an identity schema keeps emails and phones beyond the
// single email and phone traits: a schema can mark the items of an array trait
// as password identifiers, each of which then signs in. The zero value is a
// schema with no such array.
type traitLayout struct {
	// emails and phones are the names of the array identifier traits.
	emails, phones string
	// scalarEmail and scalarPhone say the schema declares the single traits
	// too.
	scalarEmail, scalarPhone bool
	// recoverEmails and recoverPhones say the arrays' items recover the
	// account.
	recoverEmails, recoverPhones bool
}

// parseLayout reads the layout of an identity schema.
func parseLayout(schema map[string]any) traitLayout {
	var l traitLayout
	traits, ok := digMap(schema, "properties", "traits", "properties")
	if !ok {
		return l
	}
	names := make([]string, 0, len(traits))
	for name := range traits {
		names = append(names, name)
	}
	// Of two arrays of a kind, the first by name is used.
	slices.Sort(names)
	_, l.scalarEmail = traits[traitEmail]
	_, l.scalarPhone = traits[traitPhone]
	for _, name := range names {
		items, ok := digMap(traits, name, "items")
		if !ok || !isIdentifierTrait(items) {
			continue
		}
		_, recovery := digMap(items, "ory.sh/kratos", "recovery")
		switch {
		case l.emails == "" && arrayOf(name, items, "email", "email"):
			l.emails, l.recoverEmails = name, recovery
		case l.phones == "" && arrayOf(name, items, "tel", "phone"):
			l.phones, l.recoverPhones = name, recovery
		}
	}
	return l
}

// arrayOf reports whether an array trait holds values of a kind, by its items'
// format, else by its name.
func arrayOf(name string, items map[string]any, format, kind string) bool {
	if f, ok := items["format"].(string); ok {
		return f == format
	}
	return strings.Contains(strings.ToLower(name), kind)
}

// withTargetFields returns l with the array traits mapping.yaml's
// target_fields name for emails and phones.
func (l traitLayout) withTargetFields(m mapping.Mapping) traitLayout {
	for _, f := range m.TargetFields {
		name, ok := importprep.Under(f.Target, "traits")
		if !ok {
			continue
		}
		switch f.CMF {
		case cmfEmails:
			l.emails = name
		case cmfPhones:
			l.phones = name
		}
	}
	return l
}

// The CMF paths of the lists target_fields can put in an array trait.
const (
	cmfEmails = "emails"
	cmfPhones = "phones"
)

// otherFields drops the target fields withTargetFields already applies.
func (l traitLayout) otherFields(fields []importprep.Field) []importprep.Field {
	var out []importprep.Field
	for _, f := range fields {
		if k, ok := importprep.Under(f.Path, "traits"); ok && k != "" && (k == l.emails || k == l.phones) {
			continue
		}
		out = append(out, f)
	}
	return out
}

// loginLimits are limits for a schema with layout l: one email or phone
// without an array trait for them.
func (l traitLayout) loginLimits(limits map[cmf.Identifier]int) map[cmf.Identifier]int {
	out := maps.Clone(limits)
	if l.emails == "" {
		out[cmf.IdentifierEmail] = 1
	}
	if l.phones == "" {
		out[cmf.IdentifierPhone] = 1
	}
	return out
}

// values are the addresses of cs, the primary one first, without repeats.
func values(cs []cmf.Contact) []cmf.Contact {
	ordered := slices.Clone(cs)
	slices.SortStableFunc(ordered, func(a, b cmf.Contact) int {
		switch {
		case a.Primary == b.Primary:
			return 0
		case a.Primary:
			return -1
		}
		return 1
	})
	seen := map[string]bool{}
	return slices.DeleteFunc(ordered, func(c cmf.Contact) bool {
		key := strings.ToLower(c.Value)
		if seen[key] {
			return true
		}
		seen[key] = true
		return false
	})
}

// buildTraitsWith is buildTraits for a schema with layout l: every email and
// phone goes in its array trait, and the single trait is only set when the
// schema declares it too.
func buildTraitsWith(u cmf.User, l traitLayout) map[string]any {
	traits := buildTraits(u)
	for _, list := range []struct {
		array, scalar string
		keepScalar    bool
		contacts      []cmf.Contact
	}{
		{l.emails, traitEmail, l.scalarEmail, u.Emails},
		{l.phones, traitPhone, l.scalarPhone, u.Phones},
	} {
		if list.array == "" || len(list.contacts) == 0 {
			continue
		}
		all := values(list.contacts)
		entries := make([]string, len(all))
		for i, c := range all {
			entries[i] = c.Value
		}
		traits[list.array] = entries
		if !list.keepScalar && list.array != list.scalar {
			delete(traits, list.scalar)
		}
	}
	return traits
}

// buildIdentityWith is buildIdentity for a schema with layout l.
func buildIdentityWith(u cmf.User, schemaID string, l traitLayout) (identity, userFlags, error) {
	id, flags, err := buildIdentity(u, schemaID)
	if err != nil || (l.emails == "" && l.phones == "") {
		return id, flags, err
	}
	// Target fields and metadata come later: only the traits of buildIdentity
	// are replaced.
	id.Traits = buildTraitsWith(u, l)
	for _, list := range []struct {
		array, via string
		recovery   bool
		contacts   []cmf.Contact
	}{
		{l.emails, "email", l.recoverEmails, u.Emails},
		{l.phones, "sms", l.recoverPhones, u.Phones},
	} {
		if list.array == "" {
			continue
		}
		id.VerifiableAddresses = slices.DeleteFunc(id.VerifiableAddresses, func(a verifiableAddress) bool { return a.Via == list.via })
		for _, c := range values(list.contacts) {
			if c.Verified {
				id.VerifiableAddresses = append(id.VerifiableAddresses, verifiableAddress{Value: c.Value, Verified: true, Via: list.via})
			}
			if list.recovery {
				id.RecoveryAddresses = append(id.RecoveryAddresses, recoveryAddress{Value: c.Value, Via: list.via})
			}
		}
	}
	return id, flags, nil
}

// readArrays adds the emails and phones of id's array traits to u, after the
// single ones, which are the primary ones.
func (l traitLayout) readArrays(u *cmf.User, id identity) {
	read := func(array string, have []cmf.Contact) []cmf.Contact {
		if array == "" {
			return have
		}
		entries, _ := id.Traits[array].([]any)
		for _, e := range entries {
			v, ok := e.(string)
			if !ok || v == "" || slices.ContainsFunc(have, func(c cmf.Contact) bool { return strings.EqualFold(c.Value, v) }) {
				continue
			}
			have = append(have, cmf.Contact{Value: v, Verified: id.addressVerified(v), Primary: len(have) == 0})
		}
		return have
	}
	u.Emails = read(l.emails, u.Emails)
	u.Phones = read(l.phones, u.Phones)
}

// schemaLayouts caches the layout of each identity schema.
type schemaLayouts struct {
	mu      sync.Mutex
	layouts map[string]traitLayout
}

// layout returns the layout of the identity schema schemaID: the one of
// IdentitySchema (--schema-file) for the schema imported against, else of the
// schema Kratos serves. A schema Kratos doesn't have has none.
func (c *Connector) layout(ctx context.Context, schemaID string) (traitLayout, error) {
	if c.IdentitySchema != nil && schemaID == c.SchemaID {
		return c.IdentitySchema.layout, nil
	}
	if c.Client == nil || schemaID == "" {
		return traitLayout{}, nil
	}
	c.layouts.mu.Lock()
	defer c.layouts.mu.Unlock()
	if l, ok := c.layouts.layouts[schemaID]; ok {
		return l, nil
	}
	var raw json.RawMessage
	_, err := c.Client.doJSON(ctx, http.MethodGet, "/schemas/"+url.PathEscape(schemaID), nil, &raw)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		err, raw = nil, nil
	}
	if err != nil {
		return traitLayout{}, fmt.Errorf("kratos: reading identity schema %q: %w", schemaID, err)
	}
	var schema map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &schema); err != nil {
			return traitLayout{}, fmt.Errorf("kratos: identity schema %q: %w", schemaID, err)
		}
	}
	l := parseLayout(schema)
	if c.layouts.layouts == nil {
		c.layouts.layouts = map[string]traitLayout{}
	}
	c.layouts.layouts[schemaID] = l
	return l, nil
}
