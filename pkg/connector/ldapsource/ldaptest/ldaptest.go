// Package ldaptest is an in-memory LDAP server for tests: it answers each
// search with the entries registered for its filter, a page at a time.
package ldaptest

import (
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Entry is a directory entry.
type Entry struct {
	DN         string
	Attributes map[string][]string
}

// Server answers binds of BindDN with Password, and searches from Results, by
// filter. A filter it doesn't have fails the search.
type Server struct {
	// URL is the server's ldap:// URL.
	URL              string
	BindDN, Password string
	Results          map[string][]Entry
	// PageSize caps a page below what the client asks for.
	PageSize int
}

// Start serves s until the test ends.
func (s *Server) Start(t testing.TB) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s.URL = "ldap://" + ln.Addr().String()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
}

func str(tag ber.Tag, v string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, tag, v, "")
}

// serve answers the requests of one connection until it is closed.
func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	reply := func(id any, op *ber.Packet, controls ...*ber.Packet) {
		p := ber.NewSequence("")
		p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
		p.AppendChild(op)
		if len(controls) > 0 {
			c := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "")
			for _, control := range controls {
				c.AppendChild(control)
			}
			p.AppendChild(c)
		}
		_, _ = conn.Write(p.Bytes())
	}
	result := func(tag ber.Tag, code uint16) *ber.Packet {
		p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
		p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, uint64(code), ""))
		p.AppendChild(str(ber.TagOctetString, ""))
		p.AppendChild(str(ber.TagOctetString, ""))
		return p
	}
	// sent is how many entries of the paged search went out.
	sent := 0
	for {
		p, err := ber.ReadPacket(conn)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, op := p.Children[0].Value, p.Children[1]
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			code := uint16(ldap.LDAPResultSuccess)
			if op.Children[1].Data.String() != s.BindDN || op.Children[2].Data.String() != s.Password {
				code = ldap.LDAPResultInvalidCredentials
			}
			reply(id, result(ldap.ApplicationBindResponse, code))
		case ldap.ApplicationSearchRequest:
			filter, err := ldap.DecompileFilter(op.Children[6])
			entries, ok := s.Results[filter]
			if err != nil || !ok {
				reply(id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultUnwillingToPerform))
				continue
			}
			size, first := s.page(p)
			if first {
				sent = 0
			}
			end := min(sent+size, len(entries))
			for _, e := range entries[sent:end] {
				reply(id, encode(e))
			}
			sent = end
			paging := ldap.NewControlPaging(0)
			if end < len(entries) {
				paging.SetCookie([]byte("more"))
			}
			reply(id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess), paging.Encode())
		default:
			return
		}
	}
}

// page returns how many entries a search asks for at most, and whether it is
// its first page.
func (s *Server) page(p *ber.Packet) (size int, first bool) {
	size, first = 1000, true
	if len(p.Children) > 2 {
		for _, child := range p.Children[2].Children {
			if c, err := ldap.DecodeControl(child); err == nil {
				if paging, ok := c.(*ldap.ControlPaging); ok {
					size, first = int(paging.PagingSize), len(paging.Cookie) == 0
				}
			}
		}
	}
	if s.PageSize > 0 {
		size = min(size, s.PageSize)
	}
	return size, first
}

func encode(e Entry) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
	p.AppendChild(str(ber.TagOctetString, e.DN))
	attributes := ber.NewSequence("")
	for name, values := range e.Attributes {
		a := ber.NewSequence("")
		a.AppendChild(str(ber.TagOctetString, name))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		for _, v := range values {
			set.AppendChild(str(ber.TagOctetString, v))
		}
		a.AppendChild(set)
		attributes.AppendChild(a)
	}
	p.AppendChild(attributes)
	return p
}
