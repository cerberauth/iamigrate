package appsource

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/sqlsource"
	"github.com/cerberauth/iamigrate/pkg/hooks"
	"github.com/cerberauth/iamigrate/pkg/importprep"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/iamigrate/pkg/progress"
	"github.com/cerberauth/iamigrate/pkg/reconcile"
	"github.com/google/uuid"
)

// The ImportError codes of an application target.
const (
	// UserExistsCode is a user the application already has.
	UserExistsCode = "USER_EXISTS"

	translationErrorCode = "TRANSLATION_ERROR"
	databaseErrorCode    = "DATABASE_ERROR"
)

// columnsRoot is the target path the columns of the users table are under.
const columnsRoot = "columns"

// TargetApp is an application users can be imported into.
type TargetApp struct {
	// Name is the application's target name.
	Name string
	// Users is its users table, and Tables the others it writes to.
	Users  string
	Tables []string
	// ID is the users table's key column ("id" if empty).
	ID           string
	Capabilities connector.Capabilities
	// Key returns the column, and its value for u, that the application
	// looks a user up by at sign-in: no two users have the same.
	Key func(u cmf.User) (column, value string)
	// Normalize renders an identifier the way the Key column stores it (as
	// is, if nil).
	Normalize func(identifier string) string
	// LowerCase is set when Key is in lower case, whatever the case the
	// application may have stored it in.
	LowerCase bool
	// Password renders a hash the way the application reads it. An error
	// says the application can't verify it.
	Password func(p cmf.Password) (string, error)
	// NoPassword returns what is stored for a user without a password: a
	// value no password matches, and that can be reset.
	NoPassword func() any
	// PasswordRow is the row of another table holding a user's password, for
	// an application that doesn't keep it in the users one.
	PasswordRow *Related
	// Fill sets the columns of the user's row.
	Fill func(d *Draft) error
	// Validate, when set, reports what else the application would refuse.
	Validate func(u cmf.User, add func(field, rule, value string))
	// Read reads a row of the users table.
	Read func(row Record) Account
	// Owned are the columns of Tables naming the user a row belongs to, by
	// table.
	Owned map[string]string
	// SQLiteTime is the layout the application stores times in on SQLite,
	// which has no type for them.
	SQLiteTime string
}

func (a TargetApp) id() string {
	if a.ID == "" {
		return colID
	}
	return a.ID
}

var (
	targetsMu sync.RWMutex
	targets   = map[string]TargetApp{}
)

// RegisterTarget makes a available as target a.Name. It panics if the name
// is taken.
func RegisterTarget(a TargetApp) {
	targetsMu.Lock()
	defer targetsMu.Unlock()
	if _, ok := targets[a.Name]; ok {
		panic("appsource: target " + a.Name + " registered twice")
	}
	targets[a.Name] = a
}

// TargetNames lists the applications users can be imported into, sorted.
func TargetNames() []string {
	targetsMu.RLock()
	defer targetsMu.RUnlock()
	names := make([]string, 0, len(targets))
	for n := range targets {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// HasTarget reports whether users can be imported into the application name.
func HasTarget(name string) bool {
	targetsMu.RLock()
	defer targetsMu.RUnlock()
	_, ok := targets[name]
	return ok
}

// TargetOptions says where an application's database is, and how its tables
// are named there.
type TargetOptions struct {
	// Driver and DSN are the sql source's (see sqlsource.ExportOptions).
	Driver, DSN string
	// TablePrefix is before the name of every table.
	TablePrefix string
	// Tables renames tables, by the name the application gives them.
	Tables map[string]string
}

// Target is a TargetConnector writing into an application's database.
type Target struct {
	app  TargetApp
	opts TargetOptions
}

// NewTarget returns the target connector of the application name. The zero
// options are enough for what it declares, not to reach a database.
func NewTarget(name string, opts TargetOptions) (*Target, error) {
	targetsMu.RLock()
	defer targetsMu.RUnlock()
	a, ok := targets[name]
	if !ok {
		return nil, fmt.Errorf("appsource: users can't be imported into %q", name)
	}
	for table, renamed := range opts.Tables {
		if table != a.Users && !slices.Contains(a.Tables, table) {
			return nil, fmt.Errorf("--table: %s has no table %q, only %s", name, table, strings.Join(append([]string{a.Users}, a.Tables...), ", "))
		}
		if renamed == "" || !plainName(renamed) {
			return nil, fmt.Errorf("--table: %q is not a table name of letters, digits and _", renamed)
		}
	}
	if !plainName(opts.TablePrefix) {
		return nil, fmt.Errorf("--table-prefix: %q holds other characters than letters, digits and _", opts.TablePrefix)
	}
	return &Target{app: a, opts: opts}, nil
}

// plainName reports whether v, which is written into queries, is only
// letters, digits and _.
func plainName(v string) bool {
	return !strings.ContainsFunc(v, func(r rune) bool {
		return r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	})
}

// Name is the application's target name.
func (t *Target) Name() string { return t.app.Name }

// Capabilities declares what the application's tables hold.
func (t *Target) Capabilities() connector.Capabilities {
	caps := t.app.Capabilities
	caps.SupportsUpsert = true
	return caps
}

// ValidateUser applies what the application would refuse, offline.
func (t *Target) ValidateUser(u cmf.User) []connector.Problem {
	var problems []connector.Problem
	add := func(field, rule, value string) {
		problems = append(problems, connector.Problem{SourceID: u.SourceID, Field: field, Rule: rule, Value: value})
	}
	if column, value := t.app.Key(u); value == "" {
		add(column, "is required: users sign in with it", "")
	}
	if p := u.Password; p != nil && p.Portable && t.Capabilities().SupportsAlgorithm(p.Algorithm) {
		if _, err := t.app.Password(*p); err != nil {
			add(colPassword, err.Error(), string(p.Algorithm))
		}
	}
	if t.app.Validate != nil {
		t.app.Validate(u, add)
	}
	return problems
}

// CheckTargetField accepts a column of the users table, its key aside.
func (t *Target) CheckTargetField(path string) error {
	if name, ok := importprep.Under(path, columnsRoot); ok && plainName(name) && canonical(name) != canonical(t.app.id()) {
		return nil
	}
	return importprep.ErrNotSettable(t.app.Name, path, "columns.<name>, a column of the users table other than its key")
}

// IsConflict reports a user the application already has.
func (*Target) IsConflict(e connector.ImportError) bool { return e.Code == UserExistsCode }

// column is a column of a table, as the database has it.
type column struct{ name, typeName string }

func (c column) integer() bool { return strings.Contains(c.typeName, "INT") }

func (c column) text() bool {
	return strings.Contains(c.typeName, "CHAR") || strings.Contains(c.typeName, "TEXT")
}

func (c column) uuid() bool { return c.typeName == "UUID" || c.typeName == "UNIQUEIDENTIFIER" }

// canonical is a column's name without what naming conventions change of it:
// emailVerified and email_verified are the same column.
func canonical(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", ""))
}

// session is an open connection to the application's database.
type session struct {
	*Target
	engine  sqlsource.Engine
	db      *sql.DB
	conn    *sql.Conn
	dialect Dialect
	// columns are the columns of each table, by lowercase name, and by
	// canonical one.
	columns map[string]map[string]column
	// cased are the values of the key column that aren't in lower case, by
	// what they are in it (see TargetApp.LowerCase).
	cased map[string][]string
	// written are the users this import wrote, by ID.
	written map[string]writtenUser
}

// writtenUser is a user of the application an import wrote: the one of the
// file it is, and whether the import created it.
type writtenUser struct {
	source  string
	created bool
}

// open connects to the database and reads which columns its tables have.
func (t *Target) open(ctx context.Context) (*session, error) {
	e, err := sqlsource.Lookup(t.opts.Driver)
	if err != nil {
		return nil, err
	}
	db, err := e.Open(t.opts.DSN)
	if err != nil {
		return nil, fmt.Errorf("opening the %s database: %w", e.Name, err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connecting to the %s database: %w", e.Name, err)
	}
	s := &session{
		Target: t, engine: e, db: db, conn: conn,
		dialect: Dialect{Driver: e.Name, Prefix: t.opts.TablePrefix}, columns: map[string]map[string]column{},
		cased: map[string][]string{}, written: map[string]writtenUser{},
	}
	if e.Name == "mysql" {
		// Else a server that isn't strict cuts short what is too long for its
		// column, an email or a password hash included.
		if _, err := conn.ExecContext(ctx, "SET SESSION sql_mode = CONCAT(@@SESSION.sql_mode, ',STRICT_ALL_TABLES')"); err != nil {
			s.close()
			return nil, fmt.Errorf("setting the strict SQL mode: %w", err)
		}
	}
	for _, table := range append([]string{t.app.Users}, t.app.Tables...) {
		if s.columns[table], err = s.readColumns(ctx, table); err != nil {
			s.close()
			return nil, fmt.Errorf("reading the columns of %s (another name is given with --table or --table-prefix): %w", s.table(table), err)
		}
	}
	key, _ := t.app.Key(cmf.User{})
	for _, name := range []string{t.app.id(), key} {
		if !s.has(t.app.Users, name) {
			s.close()
			return nil, fmt.Errorf("the table %s has no column %q", s.table(t.app.Users), name)
		}
	}
	if t.app.LowerCase {
		if err := s.readCased(ctx); err != nil {
			s.close()
			return nil, err
		}
	}
	return s, nil
}

// readCased reads the keys that aren't in lower case, once: looking for each
// user in any case would leave the column's index unused.
func (s *session) readCased(ctx context.Context) error {
	key, _ := s.app.Key(cmf.User{})
	c, _ := s.column(s.app.Users, key)
	name := s.dialect.Quote(c.name)
	rows, err := s.query(ctx, s.conn, s.statement("SELECT "+name+" FROM "+s.table(s.app.Users)+" WHERE "+name+" <> LOWER("+name+")"))
	if err != nil {
		return err
	}
	for _, row := range rows {
		v := row.Get(c.name)
		lower := strings.ToLower(v)
		s.cased[lower] = append(s.cased[lower], v)
	}
	return nil
}

func (s *session) close() {
	_ = s.conn.Close()
	_ = s.db.Close()
}

// table returns the quoted name of the application's table name.
func (s *session) table(name string) string {
	if renamed := s.opts.Tables[name]; renamed != "" {
		name = renamed
	}
	return s.dialect.Table(name)
}

func (s *session) readColumns(ctx context.Context, table string) (map[string]column, error) {
	rows, err := s.conn.QueryContext(ctx, "SELECT * FROM "+s.table(table)+" WHERE 1 = 0") //nolint:gosec // the name is checked and quoted
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	types, err := rows.ColumnTypes()
	if err != nil {
		return nil, err
	}
	out := make(map[string]column, len(types))
	for _, ct := range types {
		c := column{name: ct.Name(), typeName: strings.ToUpper(ct.DatabaseTypeName())}
		if _, ok := out[canonical(c.name)]; !ok {
			out[canonical(c.name)] = c
		}
	}
	// A column's own name comes before what others are without conventions.
	for _, ct := range types {
		out[strings.ToLower(ct.Name())] = column{name: ct.Name(), typeName: strings.ToUpper(ct.DatabaseTypeName())}
	}
	return out, rows.Err()
}

// column returns the column of the application's table called name.
func (s *session) column(table, name string) (column, bool) {
	if c, ok := s.columns[table][strings.ToLower(name)]; ok {
		return c, true
	}
	c, ok := s.columns[table][canonical(name)]
	return c, ok
}

// idColumn is the users table's key column.
func (s *session) idColumn() column {
	c, _ := s.column(s.app.Users, s.app.id())
	return c
}

// get returns the value row has in the column of the users table called name.
func (s *session) get(row Record, name string) string {
	c, _ := s.column(s.app.Users, name)
	return row.Get(c.name)
}

// has reports whether the application's table has a column.
func (s *session) has(table, name string) bool {
	_, ok := s.column(table, name)
	return ok
}

// statement is a SQL statement being written, with its arguments.
type statement struct {
	s    *session
	text strings.Builder
	args []any
}

func (s *session) statement(text string) *statement {
	st := &statement{s: s}
	st.text.WriteString(text)
	return st
}

func (st *statement) add(text string) { st.text.WriteString(text) }

// arg writes the placeholder of the value of a column.
func (st *statement) arg(c column, v any) {
	v = st.s.bind(c, v)
	if arg := st.s.engine.Arg; arg != nil {
		v = arg(c.typeName, v)
	}
	st.args = append(st.args, v)
	if p := st.s.engine.Placeholder; p != nil {
		st.add(p(len(st.args)))
		return
	}
	st.add("?")
}

// list writes "column = value" for each of values, separated by sep.
func (st *statement) list(table string, values []Value, sep string) error {
	for i, v := range values {
		c, ok := st.s.column(table, v.Column)
		if !ok {
			return fmt.Errorf("the table %s has no column %q", st.s.table(table), v.Column)
		}
		if i > 0 {
			st.add(sep)
		}
		st.add(st.s.dialect.Quote(c.name) + " = ")
		st.arg(c, v.Value)
	}
	return nil
}

// bind renders a value as the driver is to be given it.
func (s *session) bind(c column, v any) any {
	switch v := v.(type) {
	case time.Time:
		if s.engine.Name != "sqlite" {
			return v
		}
		if c.integer() {
			return v.UnixMilli()
		}
		layout := s.app.SQLiteTime
		if layout == "" {
			layout = time.DateTime
		}
		return v.Format(layout)
	case bool:
		// PostgreSQL's driver turns no value into text by itself.
		if c.text() {
			return strconv.FormatBool(v)
		}
	case float64:
		// A number of the CMF file.
		if c.text() {
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		if v == math.Trunc(v) && math.Abs(v) < 1<<53 {
			return int64(v)
		}
	case map[string]any, []any:
		if b, err := json.Marshal(v); err == nil {
			return string(b)
		}
	}
	return v
}

func (s *session) query(ctx context.Context, q sqlsource.Querier, st *statement) ([]Record, error) {
	rows, err := s.engine.QueryAll(ctx, q, st.text.String(), st.args...)
	if err != nil {
		return nil, err
	}
	out := make([]Record, len(rows))
	for i, row := range rows {
		out[i] = Record{}
		for name, v := range row {
			out[i][canonical(name)] = v
		}
		for name, v := range row {
			out[i][strings.ToLower(name)] = v
		}
	}
	return out, nil
}

// find returns the row of the users table a column identifies, its ID or its
// key, nil when there is none.
func (s *session) find(ctx context.Context, q sqlsource.Querier, name, value string) (Record, error) {
	c, ok := s.column(s.app.Users, name)
	if !ok {
		return nil, fmt.Errorf("the table %s has no column %q", s.table(s.app.Users), name)
	}
	key, _ := s.app.Key(cmf.User{})
	isKey := canonical(name) == canonical(key)
	values := []Value{{name, value}}
	if isKey {
		for _, v := range s.cased[strings.ToLower(value)] {
			if v != value {
				values = append(values, Value{name, v})
			}
		}
	}
	st := s.statement("SELECT * FROM " + s.table(s.app.Users) + " WHERE ")
	if err := st.list(s.app.Users, values, " OR "); err != nil {
		return nil, err
	}
	rows, err := s.query(ctx, q, st)
	if err != nil {
		return nil, err
	}
	// The database may hold more to be equal than the case: accents, spaces
	// at the end, or for a number whatever follows it.
	rows = slices.DeleteFunc(rows, func(row Record) bool {
		if isKey || c.uuid() {
			return !strings.EqualFold(row.Get(c.name), value)
		}
		return row.Get(c.name) != value
	})
	if len(rows) == 0 {
		return nil, nil
	}
	if len(rows) > 1 {
		return nil, fmt.Errorf("%d users have the same %s", len(rows), name)
	}
	return rows[0], nil
}

// insert writes a new row.
func (s *session) insert(ctx context.Context, tx *sql.Tx, table string, values []Value) error {
	names, st := make([]string, len(values)), s.statement("")
	for i, v := range values {
		c, ok := s.column(table, v.Column)
		if !ok {
			return fmt.Errorf("the table %s has no column %q", s.table(table), v.Column)
		}
		names[i] = s.dialect.Quote(c.name)
		if i > 0 {
			st.add(", ")
		}
		st.arg(c, v.Value)
	}
	//nolint:gosec // the names are the database's own, quoted
	_, err := tx.ExecContext(ctx, "INSERT INTO "+s.table(table)+" ("+strings.Join(names, ", ")+") VALUES ("+st.text.String()+")", st.args...)
	return err
}

// update writes values over the rows where matches.
func (s *session) update(ctx context.Context, tx *sql.Tx, table string, values, where []Value) error {
	if len(values) == 0 {
		return nil
	}
	st := s.statement("UPDATE " + s.table(table) + " SET ")
	if err := st.list(table, values, ", "); err != nil {
		return err
	}
	st.add(" WHERE ")
	if err := st.list(table, where, " AND "); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, st.text.String(), st.args...)
	return err
}

// importFailure is a user's failure, under its ImportError code.
type importFailure struct {
	code string
	err  error
}

func (e importFailure) Error() string { return e.err.Error() }
func (e importFailure) Unwrap() error { return e.err }

func untranslatable(format string, args ...any) error {
	return importFailure{translationErrorCode, fmt.Errorf(format, args...)}
}

// Import writes the users into the application's tables, each in a
// transaction of its own: one that fails leaves nothing behind.
func (t *Target) Import(ctx context.Context, r *cmf.Reader, m mapping.Mapping, opts connector.ImportOptions) (connector.ImportReport, error) {
	caps := t.Capabilities()
	applier, err := importprep.New(m, t.CheckTargetField, hooks.FromContext(ctx), importprep.WithPrimaryIdentifiers(caps.PrimaryIdentifiers), importprep.WithTarget(t.app.Name), importprep.WithCapabilities(caps))
	if err != nil {
		return connector.ImportReport{}, err
	}
	s, err := t.open(ctx)
	if err != nil {
		return connector.ImportReport{}, t.wrap(err)
	}
	defer s.close()
	for _, path := range targetPaths(m) {
		if name, ok := importprep.Under(path, columnsRoot); ok && !s.has(t.app.Users, name) {
			return connector.ImportReport{}, fmt.Errorf("%s: mapping: the table %s has no column %q", t.app.Name, s.table(t.app.Users), name)
		}
	}

	tr := importprep.NewReader(ctx, r, applier)
	tr.CountLogins(caps.LoginIdentifiers)
	var report connector.ImportReport
	// An import that stops halfway still tells who is in.
	err = s.importAll(ctx, tr, applier, m.Providers, opts.Upsert, &report)
	tr.Report(&report)
	tr.ReportLogins(&report)
	return report, err
}

func (s *session) importAll(ctx context.Context, tr *importprep.Reader, applier *importprep.Applier, providers map[string]string, upsert bool, report *connector.ImportReport) error {
	bar := progress.FromContext(ctx)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		prepared, err := tr.ReadBatch()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.importBatch(ctx, applier, prepared, providers, upsert, report); err != nil {
			return err
		}
		bar.Add(len(prepared))
	}
}

// targetPaths are the target paths a mapping always writes to.
func targetPaths(m mapping.Mapping) []string {
	var paths []string
	for _, f := range m.TargetFields {
		paths = append(paths, f.Target)
	}
	for _, r := range m.Metadata {
		paths = append(paths, r.Destination)
	}
	return paths
}

func (s *session) importBatch(ctx context.Context, applier *importprep.Applier, prepared []importprep.Prepared, providers map[string]string, upsert bool, report *connector.ImportReport) error {
	var drafts []*Draft
	var sources []string
	var bodies []any
	for _, p := range prepared {
		d, err := s.draft(p, providers)
		if err != nil {
			report.Failed = append(report.Failed, s.importError(p.User, err))
			continue
		}
		drafts, sources, bodies = append(drafts, d), append(sources, p.User.SourceID), append(bodies, d.payload())
	}
	bodies, err := applier.Payloads(ctx, sources, bodies)
	if err != nil {
		return err
	}
	for i, d := range drafts {
		if err := d.setPayload(bodies[i]); err != nil {
			report.Failed = append(report.Failed, s.importError(d.User, err))
			continue
		}
		id, updated, err := s.write(ctx, d, upsert)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			report.Failed = append(report.Failed, s.importError(d.User, err))
			continue
		}
		report.Succeeded = append(report.Succeeded, sources[i])
		report.SetTargetID(sources[i], id)
		if updated {
			report.Upserted = append(report.Upserted, sources[i])
		}
		report.PendingLinks = append(report.PendingLinks, d.pending...)
		report.DroppedIdentifiers = append(report.DroppedIdentifiers, d.dropped...)
		if d.reset {
			report.RequiresPasswordReset = append(report.RequiresPasswordReset, sources[i])
		}
		if len(d.User.MFAFactors) > 0 {
			report.RequiresReenrollment = append(report.RequiresReenrollment, sources[i])
		}
	}
	return nil
}

// write creates the user of d, or with upsert updates the one the
// application has, and returns its ID and whether it was there before.
func (s *session) write(ctx context.Context, d *Draft, upsert bool) (id string, updated bool, err error) {
	// Interrupted while it commits, a transaction may or may not have: the
	// user would be in without the report telling. Only the statements stop.
	tx, err := s.conn.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return "", false, err
	}
	defer func() { _ = tx.Rollback() }()

	keyColumn, keyValue := d.key()
	if keyValue == "" {
		return "", false, untranslatable("the user has no %s, which users sign in with", keyColumn)
	}
	existing, err := s.find(ctx, tx, keyColumn, keyValue)
	if err != nil {
		return "", false, err
	}
	idColumn := s.idColumn()
	id, err = s.chooseID(d.User, idColumn, keyColumn, keyValue)
	if err != nil {
		return "", false, err
	}
	var same Record
	if id != "" && !strings.EqualFold(keyColumn, idColumn.name) {
		same, err = s.find(ctx, tx, idColumn.name, id)
		if err != nil {
			return "", false, err
		}
		if same != nil && existing != nil && same.Get(idColumn.name) != existing.Get(idColumn.name) {
			return "", false, fmt.Errorf("the ID %s and the %s %s are those of two different users", id, keyColumn, keyValue)
		}
		if same != nil && existing == nil {
			// A number is an ID in many systems: having the same as another
			// one's user doesn't make them the same person.
			if d.User.TargetIDs[s.app.Name] == "" && isNumber(id) {
				return "", false, untranslatable("the ID %s is that of another user: assign one with the mapping's ids.target", id)
			}
			existing = same
		}
	}

	if existing != nil {
		id = existing.Get(idColumn.name)
		if by, ok := s.written[id]; ok && by.source != d.User.SourceID {
			return "", false, importFailure{UserExistsCode, fmt.Errorf("this import already wrote this user, with ID %s, from %s", id, by.source)}
		}
		if !upsert {
			return "", false, importFailure{UserExistsCode, fmt.Errorf("the application already has this user, with ID %s", id)}
		}
		// Many systems let anyone take an email for a username.
		if strings.Contains(keyValue, "@") && keyValue == s.normalize(d.User.Username) && len(d.User.Emails) > 0 && same == nil && !slices.ContainsFunc(d.User.Emails, func(c cmf.Contact) bool {
			return strings.EqualFold(s.normalize(c.Value), keyValue)
		}) {
			return "", false, untranslatable("the application has the user %s, whose email is not theirs", keyValue)
		}
	}
	if err := s.checkLogin(ctx, tx, d, id); err != nil {
		return "", false, err
	}
	if err := s.checkUnique(ctx, tx, d, id); err != nil {
		return "", false, err
	}
	if existing != nil {
		hasPassword, err := s.hasPassword(ctx, tx, existing, id)
		if err != nil {
			return "", false, err
		}
		if err := s.update(ctx, tx, s.app.Users, d.updates(existing, keyColumn, hasPassword), []Value{{idColumn.name, id}}); err != nil {
			return "", false, err
		}
	} else {
		values := append(slices.Clone(d.values), d.created...)
		if id != "" && !strings.EqualFold(keyColumn, idColumn.name) {
			values = append(values, Value{idColumn.name, id})
		}
		if err := s.insert(ctx, tx, s.app.Users, values); err != nil {
			return "", false, err
		}
		if id == "" {
			row, err := s.find(ctx, tx, keyColumn, keyValue)
			if err != nil {
				return "", false, err
			}
			if id = row.Get(idColumn.name); id == "" {
				return "", false, errors.New("the user can't be read back once inserted")
			}
		}
	}
	for _, row := range d.related {
		if err := s.writeRelated(ctx, tx, id, row); err != nil {
			return "", false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	// A user the file has twice is still one this import created.
	created := existing == nil || s.written[id].created
	s.written[id] = writtenUser{source: d.User.SourceID, created: created}
	return id, !created, nil
}

// hasPassword reports whether the user id, whose row is existing, has a
// password.
func (s *session) hasPassword(ctx context.Context, tx *sql.Tx, existing Record, id string) (bool, error) {
	row := s.app.PasswordRow
	if row == nil {
		return s.app.Read(existing).Password != nil, nil
	}
	st := s.statement("SELECT * FROM " + s.table(row.Table) + " WHERE ")
	if err := st.list(row.Table, append([]Value{{s.app.Owned[row.Table], id}}, row.Key...), " AND "); err != nil {
		return false, err
	}
	rows, err := s.query(ctx, tx, st)
	return len(rows) > 0, err
}

func isNumber(v string) bool {
	return v != "" && !strings.ContainsFunc(v, func(r rune) bool { return r < '0' || r > '9' })
}

// checkLogin refuses the federated login d keeps in the users table when it
// is that of another user than id.
func (s *session) checkLogin(ctx context.Context, tx *sql.Tx, d *Draft, id string) error {
	if d.login == nil {
		return nil
	}
	values := d.loginValues()
	if values == nil {
		return nil
	}
	other, err := s.otherWith(ctx, tx, values, id)
	if err == nil && other != "" {
		err = fmt.Errorf("the %s login %s: already linked to the user %s", d.login.link.Provider, d.login.link.Subject, other)
	}
	return err
}

// checkUnique refuses the values of d.unique that another user than id has.
func (s *session) checkUnique(ctx context.Context, tx *sql.Tx, d *Draft, id string) error {
	for _, column := range d.unique {
		for _, v := range d.values {
			if !d.same(v.Column, column) || v.Value == nil || v.Value == "" {
				continue
			}
			other, err := s.otherWith(ctx, tx, []Value{v}, id)
			if err != nil {
				return err
			}
			if other != "" {
				return fmt.Errorf("the %s %v is that of the user %s", column, v.Value, other)
			}
		}
	}
	return nil
}

// otherWith returns the ID of a user other than id whose row has values, empty
// when there is none.
func (s *session) otherWith(ctx context.Context, tx *sql.Tx, values []Value, id string) (string, error) {
	st := s.statement("SELECT * FROM " + s.table(s.app.Users) + " WHERE ")
	if err := st.list(s.app.Users, values, " AND "); err != nil {
		return "", err
	}
	rows, err := s.query(ctx, tx, st)
	if err != nil {
		return "", err
	}
	for _, row := range rows {
		if have := row.Get(s.idColumn().name); have != id {
			return have, nil
		}
	}
	return "", nil
}

// normalize renders an identifier the way the key column stores it.
func (t *Target) normalize(identifier string) string {
	if t.app.Normalize == nil {
		return identifier
	}
	return t.app.Normalize(identifier)
}

// chooseID returns the ID to create u with, empty when the database numbers
// its users.
func (s *session) chooseID(u cmf.User, id column, keyColumn, keyValue string) (string, error) {
	assigned := u.TargetIDs[s.app.Name]
	switch {
	case strings.EqualFold(keyColumn, id.name):
		return keyValue, nil
	case id.integer():
		if assigned != "" {
			return "", untranslatable("the database numbers its users: ids.target can't choose their ID")
		}
		return "", nil
	case id.uuid():
		if v, err := uuid.Parse(u.TargetID(s.app.Name)); err == nil {
			return v.String(), nil
		} else if assigned != "" {
			return "", untranslatable("the ID %q is not a UUID: %v", assigned, err)
		}
		return uuid.NewString(), nil
	}
	return u.TargetID(s.app.Name), nil
}

// writeRelated writes a row of another table for the user id, over the one
// it already has.
func (s *session) writeRelated(ctx context.Context, tx *sql.Tx, id string, row Related) error {
	owner := Value{s.app.Owned[row.Table], id}
	key := row.Key
	if row.PerUser {
		key = append([]Value{owner}, key...)
	}
	st := s.statement("SELECT * FROM " + s.table(row.Table) + " WHERE ")
	if err := st.list(row.Table, key, " AND "); err != nil {
		return err
	}
	found, err := s.query(ctx, tx, st)
	if err != nil {
		return err
	}
	values := make([]Value, len(row.Values))
	for i, v := range row.Values {
		if v.Value == UserID {
			v.Value = id
		}
		values[i] = v
	}
	if len(found) > 0 {
		for _, f := range found {
			if have := f.Get(canonical(owner.Column)); !strings.EqualFold(have, id) {
				return fmt.Errorf("%s: already linked to the user %s", row.What, have)
			}
		}
		return s.update(ctx, tx, row.Table, values, key)
	}
	for _, v := range row.Created {
		if v.Value == UserID {
			v.Value = id
		}
		// The database numbers the rows of a table whose key is a number.
		if c, _ := s.column(row.Table, v.Column); v.Value == NewID {
			if c.integer() {
				continue
			}
			v.Value = uuid.NewString()
		}
		values = append(values, v)
	}
	if !row.PerUser {
		values = append(values, owner)
	}
	return s.insert(ctx, tx, row.Table, append(values, key...))
}

func (s *session) importError(u cmf.User, err error) connector.ImportError {
	code := databaseErrorCode
	var f importFailure
	if errors.As(err, &f) {
		code = f.code
	}
	return connector.ImportError{SourceID: u.SourceID, Code: code, Message: s.maskHash(sqlsource.Redact(err, s.opts.DSN).Error(), u)}
}

// maskHash masks u's password hash in msg, as a database can quote the value
// it refuses, whole or cut short.
func (s *session) maskHash(msg string, u cmf.User) string {
	if u.Password == nil {
		return msg
	}
	secrets := []string{u.Password.Hash.Value, u.Password.PHCString}
	if u.Password.Portable {
		if hash, err := s.app.Password(*u.Password); err == nil {
			secrets = append(secrets, hash)
		}
	}
	const shortest = 12
	for _, v := range secrets {
		for n := len(v); n >= shortest; n-- {
			if strings.Contains(msg, v[:n]) {
				msg = strings.ReplaceAll(msg, v[:n], "***")
				break
			}
		}
	}
	return msg
}

func (t *Target) wrap(err error) error {
	return fmt.Errorf("%s: %w", t.app.Name, sqlsource.Redact(err, t.opts.DSN))
}

// lookup returns u's row, nil when the application has none: by id when it
// is known, else by what the user signs in with.
func (s *session) lookup(ctx context.Context, q sqlsource.Querier, u cmf.User, id string) (Record, error) {
	if id != "" {
		return s.find(ctx, q, s.app.id(), id)
	}
	name, value := s.app.Key(u)
	if value == "" {
		return nil, nil
	}
	return s.find(ctx, q, name, value)
}

// Verify reads every user back and compares their email and whether they are
// blocked.
func (t *Target) Verify(ctx context.Context, r *cmf.Reader) (connector.DiffReport, error) {
	s, err := t.open(ctx)
	if err != nil {
		return connector.DiffReport{}, t.wrap(err)
	}
	defer s.close()
	return reconcile.Run(ctx, r, func(ctx context.Context, u cmf.User, l reconcile.Lookup) (reconcile.Found, error) {
		var row Record
		var err error
		if l.TargetID == "" && l.Identifier != "" {
			name, _ := t.app.Key(u)
			row, err = s.find(ctx, s.conn, name, t.normalize(l.Identifier))
		} else {
			if _, value := t.app.Key(u); value == "" && l.TargetID == "" {
				return reconcile.Found{NoIdentifier: true}, nil
			}
			row, err = s.lookup(ctx, s.conn, u, l.TargetID)
		}
		if err != nil {
			return reconcile.Found{}, t.wrap(fmt.Errorf("reading the user %s: %w", u.SourceID, err))
		}
		if row == nil {
			return reconcile.Found{Missing: true}, nil
		}
		a := t.app.Read(row)
		f := reconcile.Found{Record: map[string]any{
			colID: row.Get(t.app.id()), colEmail: a.Email, colUsername: a.Username, "blocked": a.Blocked,
		}}
		if a.Blocked != u.Blocked {
			f.Drift = append(f.Drift, "blocked")
		}
		if len(u.Emails) > 0 && s.has(t.app.Users, colEmail) && !strings.EqualFold(a.Email, u.Emails[0].Value) {
			f.Drift = append(f.Drift, "email")
		}
		return f, nil
	})
}

// DeleteUsers deletes each user and the rows the import wrote for it, in a
// transaction of its own. A user other tables of the application refer to
// is refused by the database, and reported as failed.
func (t *Target) DeleteUsers(ctx context.Context, users []connector.DeleteRequest, dryRun bool) (connector.RollbackReport, error) {
	report := connector.RollbackReport{DryRun: dryRun}
	s, err := t.open(ctx)
	if err != nil {
		return report, t.wrap(err)
	}
	defer s.close()
	if s.engine.Name == "sqlite" {
		// SQLite only refuses to delete a user others refer to when told to.
		if _, err := s.conn.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
			return report, t.wrap(err)
		}
	}
	bar := progress.FromContext(ctx)
	for _, req := range users {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		source := req.User.SourceID
		if _, value := t.app.Key(req.User); value == "" && req.TargetID == "" {
			report.NoIdentifier = append(report.NoIdentifier, source)
			bar.Add(1)
			continue
		}
		id, err := s.deleteUser(ctx, req, dryRun)
		switch {
		case err != nil:
			report.Failed = append(report.Failed, s.importError(req.User, err))
		case id == "":
			report.NotFound = append(report.NotFound, source)
		default:
			report.Deleted = append(report.Deleted, connector.DeletedUser{SourceID: source, TargetID: id})
		}
		bar.Add(1)
	}
	return report, nil
}

// sameUser reports whether row is u's by any of what they sign in with: an ID
// that is a number is given again in a database restored or created anew.
func (s *session) sameUser(row Record, u cmf.User) bool {
	column, key := s.app.Key(u)
	if strings.EqualFold(s.get(row, column), key) {
		return true
	}
	a := s.app.Read(row)
	return (a.Username != "" && strings.EqualFold(a.Username, u.Username)) ||
		slices.ContainsFunc(u.Emails, func(c cmf.Contact) bool { return a.Email != "" && strings.EqualFold(a.Email, c.Value) })
}

// deleteUser deletes one user, and returns its ID, empty when the
// application has none.
func (s *session) deleteUser(ctx context.Context, req connector.DeleteRequest, dryRun bool) (string, error) {
	tx, err := s.conn.BeginTx(context.WithoutCancel(ctx), nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	row, err := s.lookup(ctx, tx, req.User, req.TargetID)
	if err != nil || row == nil {
		return "", err
	}
	id := row.Get(s.app.id())
	if s.idColumn().integer() && !s.sameUser(row, req.User) {
		return "", fmt.Errorf("the ID %s is that of another user now", id)
	}
	if dryRun {
		return id, nil
	}
	remove := func(table, name string) error {
		st := s.statement("DELETE FROM " + s.table(table) + " WHERE ")
		if err := st.list(table, []Value{{name, id}}, ""); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, st.text.String(), st.args...)
		return err
	}
	for _, table := range s.app.Tables {
		if err := remove(table, s.app.Owned[table]); err != nil {
			return "", err
		}
	}
	if err := remove(s.app.Users, s.app.id()); err != nil {
		return "", err
	}
	return id, tx.Commit()
}
