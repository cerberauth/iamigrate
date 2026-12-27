// Package appsource implements the SourceConnectors of applications keeping
// their users in their own SQL database. Each application is a built-in
// query over its tables and a reading of its rows, on top of the sql source:
// see Register.
package appsource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/flatfile"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/cerberauth/iamigrate/pkg/mapping"
)

// App is an application users can be exported from.
type App struct {
	// Name is the application's --source value.
	Name string
	// Prefix is the prefix the application installs its table names with,
	// and PrefixRequired is set when each installation gets its own.
	Prefix         string
	PrefixRequired bool
	// Query returns the query selecting the users, one row each.
	Query func(Dialect) string
	// Related, when set, returns a query of further rows of the users, any
	// number per user, told apart by their user_id column.
	Related func(Dialect) string
	// User reads one row of Query, with the Related rows of its id column.
	User func(row Record, related []Record) Account
	// WithSecret, when set, completes an account with the application's own
	// secret, which its database doesn't hold.
	WithSecret func(a *Account, secret string)
}

// Record is a row, by lowercase column name. A NULL column is empty.
type Record map[string]string

// Get returns the value of the column name, whatever its case.
func (r Record) Get(name string) string { return r[strings.ToLower(name)] }

// Has reports whether the row has the column name, which an application's
// version or plugins may or may not add to its tables.
func (r Record) Has(name string) bool {
	_, ok := r[strings.ToLower(name)]
	return ok
}

// Bool reports whether the column name is true, a number other than 0
// included.
func (r Record) Bool(name string) bool {
	v := r.Get(name)
	if b, err := strconv.ParseBool(v); err == nil {
		return b
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return err == nil && n != 0
}

// Account is a user as an application's rows describe it.
type Account struct {
	ID, Email, Username, Phone  string
	Name, GivenName, FamilyName string
	Locale                      string
	EmailUnverified, Blocked    bool
	// Password is nil when the user has none, and not portable when it is
	// hashed in a way CMF can't carry.
	Password *cmf.Password
	// ResetRequired is set for a password left out altogether, as one stored
	// in clear is, for the user to reset.
	ResetRequired bool
	// PhoneVerified tells a confirmed Phone.
	PhoneVerified bool
	// Links are the social and enterprise logins of the user.
	Links []cmf.LinkedIdentity
	// Metadata is kept in the user's app_metadata; empty values are left out.
	Metadata map[string]string
}

// Dialect names tables the way the application's database wants them.
type Dialect struct {
	Driver, Prefix string
}

// Quote quotes an identifier.
func (d Dialect) Quote(name string) string {
	switch d.Driver {
	case "mysql":
		return "`" + name + "`"
	case "sqlserver":
		return "[" + name + "]"
	}
	return `"` + name + `"`
}

// Table returns the quoted name of a table, with the prefix.
func (d Dialect) Table(name string) string { return d.Quote(d.Prefix + name) }

var (
	appsMu sync.RWMutex
	apps   = map[string]App{}
)

// Register makes a available as --source a.Name. It panics if the name is
// taken.
func Register(a App) {
	appsMu.Lock()
	defer appsMu.Unlock()
	if _, ok := apps[a.Name]; ok {
		panic("appsource: " + a.Name + " registered twice")
	}
	apps[a.Name] = a
}

// Names lists the registered applications, sorted.
func Names() []string {
	appsMu.RLock()
	defer appsMu.RUnlock()
	names := make([]string, 0, len(apps))
	for n := range apps {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// Has reports whether name is a registered application.
func Has(name string) bool {
	appsMu.RLock()
	defer appsMu.RUnlock()
	_, ok := apps[name]
	return ok
}

// TakesSecret reports whether the application name takes a secret.
func TakesSecret(name string) bool {
	appsMu.RLock()
	defer appsMu.RUnlock()
	return apps[name].WithSecret != nil
}

// ExportOptions configures an export from an application's database.
type ExportOptions struct {
	connector.BaseExportOptions
	// Driver and DSN are the sql source's (see sqlsource.ExportOptions).
	Driver, DSN string
	// TablePrefix replaces the application's own, when set.
	TablePrefix *string
	// Query replaces the built-in users query, for a customized schema. It
	// must return the columns the built-in one does.
	Query string
	// Secret is the application's own, for one that takes one (see
	// TakesSecret).
	Secret string
	// Mapping is as for the sql source.
	Mapping mapping.Mapping
}

// Connector is a SourceConnector over an application's database.
type Connector struct{ app App }

// New returns the source connector of the application name.
func New(name string) (*Connector, error) {
	appsMu.RLock()
	defer appsMu.RUnlock()
	a, ok := apps[name]
	if !ok {
		return nil, fmt.Errorf("appsource: unknown application %q", name)
	}
	return &Connector{app: a}, nil
}

// Name is the application's --source value.
func (c *Connector) Name() string { return c.app.Name }

// Export runs the application's queries and writes its users to w.
func (c *Connector) Export(ctx context.Context, w *cmf.Writer, eo connector.ExportOptions) (connector.Manifest, error) {
	opts, ok := eo.(ExportOptions)
	if !ok {
		return connector.Manifest{}, fmt.Errorf("%s: Export requires appsource.ExportOptions, got %T", c.app.Name, eo)
	}
	d, err := c.dialect(opts)
	if err != nil {
		return connector.Manifest{}, err
	}
	if opts.Secret != "" && c.app.WithSecret == nil {
		return connector.Manifest{}, fmt.Errorf("%s takes no --app-secret", c.app.Name)
	}
	query := opts.Query
	if strings.TrimSpace(query) == "" {
		query = c.app.Query(d)
	}

	accounts := map[string]Account{}
	var resets []string
	sql := sqlsource.ExportOptions{
		Driver: opts.Driver, DSN: opts.DSN, Query: query, Mapping: opts.Mapping,
		Provenance: c.app.Name, BinaryAsText: true, KeepNulls: true,
		Adapt: func(users flatfile.RowReader, related []map[string]string) flatfile.RowReader {
			byUser := map[string][]Record{}
			for _, row := range related {
				r := record(row)
				byUser[r.Get("user_id")] = append(byUser[r.Get("user_id")], r)
			}
			return &rows{app: c.app, secret: opts.Secret, rows: users, related: byUser, accounts: accounts}
		},
		Finish: func(u *cmf.User, row map[string]string) {
			a, ok := take(accounts, u, row)
			if !ok {
				return
			}
			finish(u, a)
			if a.ResetRequired || (u.Password != nil && !u.Password.Portable) {
				resets = append(resets, u.SourceID)
			}
		},
	}
	if c.app.Related != nil {
		sql.RelatedQuery = c.app.Related(d)
	}
	manifest, err := sqlsource.New().Export(ctx, w, sql)
	manifest.RequiresPasswordReset = resets
	if err != nil {
		return manifest, fmt.Errorf("%s: %w", c.app.Name, err)
	}
	return manifest, nil
}

// dialect returns how the application's tables are named in the database the
// options describe.
func (c *Connector) dialect(opts ExportOptions) (Dialect, error) {
	d := Dialect{Driver: opts.Driver, Prefix: c.app.Prefix}
	if opts.TablePrefix != nil {
		d.Prefix = *opts.TablePrefix
	} else if c.app.PrefixRequired {
		return d, errors.New("--table-prefix is required: each " + c.app.Name + " installation has its own")
	}
	// The prefix is written into the queries.
	if strings.ContainsFunc(d.Prefix, func(r rune) bool {
		return r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	}) {
		return d, fmt.Errorf("--table-prefix: %q holds other characters than letters, digits and _", d.Prefix)
	}
	return d, nil
}

func record(row map[string]string) Record {
	r := make(Record, len(row))
	for k, v := range row {
		r[strings.ToLower(k)] = v
	}
	return r
}

// colAccount is the column of a flat record telling which account it was read
// from, as the mapping can change every other one, its source ID included.
const colAccount = "_account"

// take removes from accounts, and returns, the one u was mapped from, by the
// record's colAccount, or by u's source ID when a hook replaced the record.
func take(accounts map[string]Account, u *cmf.User, row map[string]string) (Account, bool) {
	delete(u.AppMetadata, colAccount)
	if len(u.AppMetadata) == 0 {
		u.AppMetadata = nil
	}
	key := row[colAccount]
	if key == "" {
		for k, a := range accounts {
			if a.ID == u.SourceID {
				key = k
				break
			}
		}
	}
	a, ok := accounts[key]
	delete(accounts, key)
	return a, ok
}

// rows reads an application's rows as the flat records the sql source maps,
// keeping what a flat record can't hold for Finish.
type rows struct {
	app      App
	secret   string
	rows     flatfile.RowReader
	related  map[string][]Record
	accounts map[string]Account
	read     int
}

func (r *rows) Next() (map[string]string, error) {
	row, err := r.rows.Next()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, err
	}
	rec := record(row)
	a := r.app.User(rec, r.related[rec.Get("id")])
	if r.secret != "" {
		r.app.WithSecret(&a, r.secret)
	}
	out := map[string]string{
		"source_id": a.ID, "email": a.Email, "username": a.Username,
		"given_name": a.GivenName, "family_name": a.FamilyName, "locale": a.Locale,
		"blocked":        strconv.FormatBool(a.Blocked),
		"email_verified": strconv.FormatBool(!a.EmailUnverified),
	}
	for k, v := range a.Metadata {
		if v != "" {
			out["app_metadata."+k] = v
		}
	}
	if p := a.Password; p != nil && !p.Portable && !looksHashed(p.Hash.Value) {
		a.Password, a.ResetRequired = nil, true
	}
	r.read++
	key := strconv.Itoa(r.read)
	out[colAccount] = key
	r.accounts[key] = a
	return out, nil
}

// finish adds to u what its flat record didn't hold.
func finish(u *cmf.User, a Account) {
	u.Password = a.Password
	u.LinkedIdentities = a.Links
	if a.Phone != "" {
		u.Phones = []cmf.Contact{{Value: a.Phone, Verified: a.PhoneVerified, Primary: true}}
	}
	if u.Profile.Name == "" {
		u.Profile.Name = a.Name
	}
}

// federated is a social or enterprise login.
func federated(provider, subject string) cmf.LinkedIdentity {
	return cmf.LinkedIdentity{Kind: cmf.LinkFederated, Provider: provider, Subject: subject}
}
