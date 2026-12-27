// Package ldapsource implements a SourceConnector over an LDAP directory
// (OpenLDAP, 389 Directory Server): its entries become flat records, mapped
// into CMF through mapping.yaml like a flat file's, and its groups
// organizations or roles.
package ldapsource

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"time"

	"github.com/cerberauth/iamigrate/pkg/cmf"
	"github.com/cerberauth/iamigrate/pkg/connector"
	"github.com/cerberauth/iamigrate/pkg/connector/flatfile"
	"github.com/cerberauth/iamigrate/pkg/mapping"
	"github.com/cerberauth/x/fsx"
	"github.com/go-ldap/ldap/v3"
)

// Name is the connector's identifier, as used for --source.
const Name = "ldap"

// What the directory's groups become.
const (
	GroupsAsOrganizations = "organizations"
	GroupsAsRoles         = "roles"
	GroupsAsNone          = "none"
)

// The filters used when none is given.
const (
	DefaultFilter      = "(objectClass=inetOrgPerson)"
	DefaultGroupFilter = "(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))"
)

// pageSize is how many entries are asked for at a time, and go through the
// mapping and its hooks together.
const pageSize = 500

// timeout bounds connecting and each request.
const timeout = 60 * time.Second

// ExportOptions configures an export from a directory.
type ExportOptions struct {
	connector.BaseExportOptions
	// URL is the server, ldaps://host[:port] or ldap://host[:port].
	URL string
	// StartTLS upgrades an ldap:// connection to TLS before anything is sent.
	StartTLS bool
	// Insecure allows an ldap:// connection without StartTLS.
	Insecure bool
	// CAFile is a PEM file of the certificate authorities the server's
	// certificate is checked against, instead of the system's.
	CAFile string
	// BindDN and Password sign in; without a BindDN the search is anonymous.
	// Password is never logged.
	BindDN, Password string
	// BaseDN is where users are searched, and Filter which entries are users
	// (DefaultFilter).
	BaseDN, Filter string
	// GroupsAs says what groups become (GroupsAs*). Required.
	GroupsAs string
	// GroupBaseDN is where groups are searched (BaseDN), and GroupFilter
	// which entries are groups (DefaultGroupFilter).
	GroupBaseDN, GroupFilter string
	// Mapping maps attributes into CMF, over the inetOrgPerson defaults.
	Mapping mapping.Mapping
	// HashHints are as for a flat file.
	HashHints map[string]cmf.Algorithm
}

// Check reports what the options lack or don't allow, before connecting.
func (o ExportOptions) Check() error {
	u, err := url.Parse(o.URL)
	if err != nil || u.Host == "" || (u.Scheme != "ldap" && u.Scheme != "ldaps") {
		return fmt.Errorf("ldap: a URL of the form ldaps://host[:port] is required, got %q", o.URL)
	}
	if u.Scheme == "ldap" && !o.StartTLS && !o.Insecure {
		return errors.New("ldap: use ldaps:// or StartTLS: passwords would travel in clear (--insecure allows it)")
	}
	if u.Scheme == "ldaps" && o.StartTLS {
		return errors.New("ldap: StartTLS only applies to ldap://")
	}
	if o.BaseDN == "" {
		return errors.New("ldap: a base DN is required")
	}
	switch o.GroupsAs {
	case GroupsAsOrganizations, GroupsAsRoles, GroupsAsNone:
	default:
		return fmt.Errorf("ldap: say what groups become: %s, %s or %s", GroupsAsOrganizations, GroupsAsRoles, GroupsAsNone)
	}
	return nil
}

// Connector is a SourceConnector over an LDAP directory.
type Connector struct {
	dir             *connector.Directory
	activeDirectory bool
	// open connects to the directory, dial unless a test replaces it.
	open func(ExportOptions) (searcher, error)
}

// searcher is what an export needs of a connection.
type searcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	Close() error
}

// New returns an LDAP source connector.
func New() *Connector { return &Connector{} }

func (c *Connector) Name() string {
	if c.activeDirectory {
		return ActiveDirectoryName
	}
	return Name
}

// Directory returns the organizations or roles the last Export made of the
// groups, nil when it left them aside.
func (c *Connector) Directory() *connector.Directory { return c.dir }

// Export streams the users of the directory into w.
func (c *Connector) Export(ctx context.Context, w *cmf.Writer, eo connector.ExportOptions) (connector.Manifest, error) {
	c.dir = nil
	opts, ok := eo.(ExportOptions)
	if !ok {
		return connector.Manifest{}, fmt.Errorf("ldap: Export requires ldapsource.ExportOptions, got %T", eo)
	}
	if err := opts.Check(); err != nil {
		return connector.Manifest{}, err
	}
	open := c.open
	if open == nil {
		open = func(o ExportOptions) (searcher, error) { return dial(o) }
	}
	conn, err := open(opts)
	if err != nil {
		return connector.Manifest{}, err
	}
	defer func() { _ = conn.Close() }()
	// A cancelled context closes the connection, which fails the request in
	// progress.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	var groups *groupIndex
	if opts.GroupsAs != GroupsAsNone {
		if c.activeDirectory && opts.GroupFilter == "" {
			opts.GroupFilter = DefaultActiveDirectoryGroupFilter
		}
		if groups, err = readGroups(ctx, conn, opts); err != nil {
			return connector.Manifest{}, fmt.Errorf("ldap: reading groups: %w", err)
		}
		if c.activeDirectory {
			if err := resolveNested(ctx, conn, opts, userFilter(opts, c.activeDirectory), groups); err != nil {
				return connector.Manifest{}, fmt.Errorf("ldap: resolving nested groups: %w", err)
			}
		}
	}

	rows := newEntryRows(ctx, conn, opts, groups, c.activeDirectory)
	manifest, err := flatfile.New().ExportRows(ctx, w, rows, nil, flatfile.ExportOptions{
		Mapping: rows.mapping, HashHints: opts.HashHints, Provenance: c.Name(), Finish: rows.finish,
	}, pageSize)
	manifest.RequiresPasswordReset = rows.resets
	if err != nil {
		if ctx.Err() != nil {
			return manifest, ctx.Err()
		}
		return manifest, fmt.Errorf("ldap: %w", err)
	}
	if groups != nil {
		c.dir = &groups.directory
	}
	return manifest, nil
}

// dial connects to the directory, over TLS unless Insecure, and signs in.
func dial(opts ExportOptions) (*ldap.Conn, error) {
	u, err := url.Parse(opts.URL)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if opts.CAFile != "" {
		pem, err := fsx.ReadFile(opts.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ldap: reading the CA file: %w", err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ldap: %s holds no PEM certificate", opts.CAFile)
		}
	}
	conn, err := ldap.DialURL(opts.URL, ldap.DialWithDialer(&net.Dialer{Timeout: timeout}), ldap.DialWithTLSConfig(config))
	if err != nil {
		return nil, fmt.Errorf("ldap: connecting to %s: %w", u.Host, err)
	}
	conn.SetTimeout(timeout)
	if opts.StartTLS {
		if err := conn.StartTLS(config); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("ldap: StartTLS with %s: %w", u.Host, err)
		}
	}
	if opts.BindDN != "" {
		if err := conn.Bind(opts.BindDN, opts.Password); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("ldap: binding as %s: %w", opts.BindDN, err)
		}
	}
	return conn, nil
}

// pager reads the entries of a search a page at a time.
type pager struct {
	conn    searcher
	request *ldap.SearchRequest
	paging  *ldap.ControlPaging
	done    bool
}

func newPager(conn searcher, base, filter string, attributes []string) *pager {
	paging := ldap.NewControlPaging(pageSize)
	return &pager{
		conn: conn, paging: paging,
		request: ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
			filter, attributes, []ldap.Control{paging}),
	}
}

// next returns the following page, nil once there is none.
func (p *pager) next() ([]*ldap.Entry, error) {
	if p.done {
		return nil, nil
	}
	res, err := p.conn.Search(p.request)
	if err != nil {
		return nil, err
	}
	control, ok := ldap.FindControl(res.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if ok && len(control.Cookie) > 0 {
		p.paging.SetCookie(control.Cookie)
	} else {
		p.done = true
	}
	return res.Entries, nil
}
