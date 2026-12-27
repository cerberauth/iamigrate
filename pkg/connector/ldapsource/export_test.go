package ldapsource

import "github.com/go-ldap/ldap/v3"

// Recorded makes c read searches from search instead of a directory.
func Recorded(c *Connector, search func(*ldap.SearchRequest) (*ldap.SearchResult, error)) {
	c.open = func(ExportOptions) (searcher, error) { return recorded(search), nil }
}

type recorded func(*ldap.SearchRequest) (*ldap.SearchResult, error)

func (r recorded) Search(req *ldap.SearchRequest) (*ldap.SearchResult, error) { return r(req) }
func (recorded) Close() error                                                 { return nil }
