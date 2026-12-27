package appsource

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/importprep"
)

// Value is the value a column is given.
type Value struct {
	Column string
	Value  any
}

type placeholder int

// The values of a Related row only known once it is written.
const (
	// UserID is the ID of the user the row belongs to.
	UserID placeholder = iota
	// NewID is a new ID of the row's own.
	NewID
)

// Related is a row of another table than the users one, for a user.
type Related struct {
	Table string
	// Key tells the row apart, among the user's own rows if PerUser is set.
	Key     []Value
	PerUser bool
	// Values are its other columns, and Created the ones only a new row is
	// given.
	Values, Created []Value
	// What names the row in an error.
	What string
}

// Draft is the row of a user being imported, built by TargetApp.Fill.
type Draft struct {
	User cmf.User
	// Password is what to store as the user's password: its hash, else the
	// application's TargetApp.NoPassword.
	Password any
	// HasPassword tells a hash from no password.
	HasPassword bool
	// Links are the federated logins whose provider the mapping names.
	Links []connector.FederatedLink
	Now   time.Time

	s               *session
	values, created []Value
	related         []Related
	pending         []connector.PendingLink
	dropped         []connector.DroppedIdentifier
	reset           bool
	verified        []verifiedColumn
	login           *loginColumns
	unique          []string
}

// verifiedColumn records that the contact another column holds is verified.
type verifiedColumn struct {
	column, contact string
	verified        bool
}

// loginColumns are the ones holding the only federated login a user has.
type loginColumns struct {
	provider, subject string
	link              connector.FederatedLink
}

// draft builds the row of a user.
func (s *session) draft(p importprep.Prepared, providers map[string]string) (*Draft, error) {
	u := p.User
	name, value := s.app.Key(u)
	if value == "" {
		return nil, untranslatable("the user has no %s, which users sign in with", name)
	}
	d := &Draft{User: u, Now: time.Now().UTC().Truncate(time.Second), s: s}
	if u.Password != nil && u.Password.Portable {
		if !s.app.Capabilities.SupportsAlgorithm(u.Password.Algorithm) {
			return nil, untranslatable("%s can't verify %s passwords", s.app.Name, u.Password.Algorithm)
		}
		hash, err := s.app.Password(*u.Password)
		if err != nil {
			return nil, importFailure{translationErrorCode, err}
		}
		d.Password, d.HasPassword = hash, true
	} else {
		d.Password, d.reset = s.app.NoPassword(), true
	}
	d.Links, d.pending = connector.FederatedLinks(u, providers)
	if err := s.app.Fill(d); err != nil {
		return nil, err
	}
	for _, f := range p.Fields {
		column, _ := importprep.Under(f.Path, columnsRoot)
		if !d.Has(column) {
			return nil, untranslatable("the table %s has no column %q", s.table(s.app.Users), column)
		}
		d.Set(column, f.Value)
	}
	return d, nil
}

// Has reports whether the users table has a column.
func (d *Draft) Has(column string) bool { return d.s.has(d.s.app.Users, column) }

// same reports whether two names are those of the same column of the users
// table.
func (d *Draft) same(a, b string) bool {
	ca, ok := d.s.column(d.s.app.Users, a)
	cb, ok2 := d.s.column(d.s.app.Users, b)
	return ok && ok2 && ca == cb
}

// Set gives a column of the user's row its value.
func (d *Draft) Set(column string, v any) {
	named := func(have Value) bool { return d.same(have.Column, column) }
	d.created = slices.DeleteFunc(d.created, named)
	if i := slices.IndexFunc(d.values, named); i >= 0 {
		d.values[i].Value = v
		return
	}
	d.values = append(d.values, Value{column, v})
}

// SetOptional is Set for a column that the application may not have. It
// reports whether it does. A user the application already has keeps what they
// have there when the file has nothing for them, v being nil.
func (d *Draft) SetOptional(column string, v any) bool {
	if !d.Has(column) {
		return false
	}
	if v == nil {
		d.SetNew(column, nil)
		return true
	}
	d.Set(column, v)
	return true
}

// SetNew gives a column its value when the user is created only.
func (d *Draft) SetNew(column string, v any) {
	if d.Has(column) {
		d.created = append(d.created, Value{column, v})
	}
}

// SetPassword gives the password column its value. A user the application
// already has keeps their password when the file has none for them.
func (d *Draft) SetPassword(column string) {
	if d.HasPassword {
		d.Set(column, d.Password)
		return
	}
	d.created = append(d.created, Value{column, d.Password})
}

// SetVerified records whether what the column contact holds is verified, as
// yes or no. It never takes from a user the application already has what they
// verified there, nor verifies what they didn't as long as they keep a
// password the file doesn't have: whoever signed up with it may not be the
// owner of the contact.
func (d *Draft) SetVerified(column, contact string, verified bool, yes, no any) {
	if !d.Has(column) {
		return
	}
	v := no
	if verified {
		v = yes
	}
	d.SetNew(column, v)
	d.verified = append(d.verified, verifiedColumn{column, contact, verified})
}

// SetLogin links the user's federated login kept in two columns of their row,
// which only have room for one. A user the application already has keeps
// theirs.
func (d *Draft) SetLogin(provider, subject string, l connector.FederatedLink) {
	d.SetNew(provider, l.Provider)
	d.SetNew(subject, l.Subject)
	d.login = &loginColumns{provider, subject, l}
}

// createdValue is the value a new user is given in a column.
func (d *Draft) createdValue(column string) (Value, bool) {
	i := slices.IndexFunc(d.created, func(v Value) bool { return d.same(v.Column, column) })
	if i < 0 {
		return Value{}, false
	}
	return d.created[i], true
}

// loginValues are the columns SetLogin set, nil when target fields or a hook
// set them since.
func (d *Draft) loginValues() []Value {
	provider, ok := d.createdValue(d.login.provider)
	subject, ok2 := d.createdValue(d.login.subject)
	if !ok || !ok2 {
		return nil
	}
	return []Value{provider, subject}
}

// updates are the columns to change of the user the application already has
// as existing.
func (d *Draft) updates(existing Record, key string) []Value {
	have := d.s.app.Read(existing)
	hasPassword := have.Password != nil
	if hasPassword {
		d.reset = false
	}
	// The key is in the case the user signs in with.
	values := slices.DeleteFunc(slices.Clone(d.values), func(v Value) bool {
		s, ok := v.Value.(string)
		return ok && d.same(v.Column, key) && strings.EqualFold(s, d.s.get(existing, key))
	})
	for _, c := range d.verified {
		v, ok := d.createdValue(c.column)
		if !ok {
			continue
		}
		contact, changed := "", false
		for _, set := range d.values {
			if d.same(set.Column, c.contact) {
				contact, _ = set.Value.(string)
				changed = !strings.EqualFold(contact, d.s.get(existing, c.contact))
			}
		}
		was := d.s.get(existing, c.column)
		unverified := was == "" || was == "0" || strings.EqualFold(was, "false")
		if changed || (c.verified && unverified && (d.HasPassword || !hasPassword)) {
			values = append(values, v)
		}
	}
	if d.login != nil {
		if login := d.loginValues(); login != nil {
			provider, subject := d.s.get(existing, d.login.provider), d.s.get(existing, d.login.subject)
			switch {
			case provider == "" || subject == "":
				values = append(values, login...)
			case provider != d.login.link.Provider || subject != d.login.link.Subject:
				d.Unlinked(d.login.link)
			}
		}
	}
	return values
}

// SetBlocked records whether the user is blocked in the first of columns the
// application has, as blocked, else NULL. A blocked user is refused when it
// has none, rather than imported able to sign in, and one the application
// itself blocked, locked or deleted stays so.
func (d *Draft) SetBlocked(blocked any, columns ...string) error {
	for _, c := range columns {
		if d.Has(c) {
			if d.User.Blocked {
				d.Set(c, blocked)
			} else {
				d.SetNew(c, nil)
			}
			return nil
		}
	}
	if d.User.Blocked {
		return untranslatable("the user is blocked, and the table %s has no column to tell (%s)", d.s.table(d.s.app.Users), strings.Join(columns, ", "))
	}
	return nil
}

// SetActive records whether the user can sign in, in a column that tells in
// one way or the other. As with SetBlocked, whoever the application itself
// blocked stays so.
func (d *Draft) SetActive(column string, active, blocked any) {
	if d.User.Blocked {
		d.Set(column, blocked)
		return
	}
	d.SetNew(column, active)
}

// Relate adds a row of another table.
func (d *Draft) Relate(r Related) { d.related = append(d.related, r) }

// Unlinked reports a federated login the application has no place for.
func (d *Draft) Unlinked(l connector.FederatedLink) {
	d.pending = append(d.pending, connector.PendingLink{SourceID: d.User.SourceID, Provider: l.Provider, Subject: l.Subject})
}

// Drop reports an identifier the application has no place for.
func (d *Draft) Drop(kind cmf.Identifier, value string) {
	if value != "" {
		d.dropped = append(d.dropped, connector.DroppedIdentifier{SourceID: d.User.SourceID, Kind: string(kind), Value: value})
	}
}

// Email returns the user's email, and whether it is verified.
func (d *Draft) Email() (string, bool) {
	return firstEmail(d.User), len(d.User.Emails) > 0 && d.User.Emails[0].Verified
}

// firstEmail is u's primary email.
func firstEmail(u cmf.User) string {
	if len(u.Emails) == 0 {
		return ""
	}
	return u.Emails[0].Value
}

// lowerEmail is the email of u as the applications that ignore its case
// store it.
func lowerEmail(u cmf.User) string { return lowerIdentifier(firstEmail(u)) }

func lowerIdentifier(v string) string { return strings.ToLower(strings.TrimSpace(v)) }

// login is what u signs in with where that is one name: their username, else
// their email, or the other way around when the mapping prefers the email.
func login(u cmf.User) string {
	if u.Username == "" || (u.Login == cmf.IdentifierEmail && len(u.Emails) > 0) {
		return firstEmail(u)
	}
	return u.Username
}

// SetText is Set for a column that is empty, not NULL, when the user has
// nothing for it. A user the application already has keeps what they have.
func (d *Draft) SetText(column, v string) {
	if v == "" {
		d.SetNew(column, "")
		return
	}
	d.Set(column, v)
}

// Unique refuses the user when another one of the application has the same
// value in a column, which it lets happen but doesn't cope with.
func (d *Draft) Unique(column string) { d.unique = append(d.unique, column) }

// SetName gives a column the user's full name, or for a new user without one,
// as the applications require it, whatever they are known by.
func (d *Draft) SetName(column string) {
	p := d.User.Profile
	if name := firstOf(p.Name, strings.TrimSpace(p.GivenName+" "+p.FamilyName)); name != "" {
		d.SetOptional(column, name)
		return
	}
	d.SetNew(column, firstOf(p.Nickname, d.User.Username, firstEmail(d.User)))
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// payload is the row as an import.payload hook sees it, by column.
func (d *Draft) payload() any {
	columns := map[string]any{}
	for _, list := range [][]Value{d.values, d.created} {
		for _, v := range list {
			columns[v.Column] = v.Value
		}
	}
	return map[string]any{columnsRoot: columns}
}

// setPayload takes the row an import.payload hook answered: the columns it
// changed or added, less the ones it left out.
func (d *Draft) setPayload(v any) error {
	raw, ok := v.(json.RawMessage)
	if !ok {
		return nil
	}
	var answer struct {
		Columns map[string]any `json:"columns"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return untranslatable("the import.payload hook answered no row: %v", err)
	}
	var changed []Value
	keep := func(list []Value) []Value {
		var out []Value
		for _, v := range list {
			answered, ok := answer.Columns[v.Column]
			delete(answer.Columns, v.Column)
			if !ok {
				continue
			}
			// A value sent back as it was keeps its type.
			was, _ := json.Marshal(v.Value)
			is, _ := json.Marshal(answered)
			if !bytes.Equal(was, is) {
				changed = append(changed, Value{v.Column, answered})
			}
			out = append(out, v)
		}
		return out
	}
	d.values, d.created = keep(d.values), keep(d.created)
	for _, v := range changed {
		d.Set(v.Column, v.Value)
	}
	for name, v := range answer.Columns {
		if !d.Has(name) || canonical(name) == canonical(d.s.app.id()) {
			return untranslatable("the import.payload hook sets %q, which can't be set", name)
		}
		d.Set(name, v)
	}
	return nil
}

// key is what tells the user apart, as its row has it: empty when the row has
// none.
func (d *Draft) key() (column, value string) {
	column, _ = d.s.app.Key(d.User)
	for _, v := range d.values {
		if d.same(v.Column, column) {
			value, _ = v.Value.(string)
		}
	}
	return column, value
}
