package cmf

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Writer streams CMF user records out as JSONL, gzip-compressed unless
// created with NewPlainWriter.
type Writer struct {
	gz      *gzip.Writer // nil when writing uncompressed
	enc     *json.Encoder
	observe func(User)
}

// Observe calls fn with every user written from now on, after it is
// written, so a caller can summarize an output it can't read back (an
// encrypted one).
func (w *Writer) Observe(fn func(User)) { w.observe = fn }

// NewWriter wraps w as a streaming CMF writer that gzip-compresses its
// output. Callers must call Close to flush the gzip stream.
func NewWriter(w io.Writer) *Writer {
	gz := gzip.NewWriter(w)
	return &Writer{gz: gz, enc: json.NewEncoder(gz)}
}

// NewPlainWriter wraps w as a streaming CMF writer that emits uncompressed
// JSONL. Readers detect the format, so the result imports like a gzipped one.
func NewPlainWriter(w io.Writer) *Writer {
	return &Writer{enc: json.NewEncoder(w)}
}

// WriteUser validates and writes one CMF user record as a JSONL line.
func (w *Writer) WriteUser(u User) error {
	if u.CMFVersion == "" {
		u.CMFVersion = Version
	}
	if err := ValidateUser(u); err != nil {
		return err
	}
	if err := w.enc.Encode(u); err != nil {
		return fmt.Errorf("cmf: writing user %q: %w", u.SourceID, err)
	}
	if w.observe != nil {
		w.observe(u)
	}
	return nil
}

// Close flushes and closes the gzip stream, if any. It never closes the
// underlying writer.
func (w *Writer) Close() error {
	if w.gz == nil {
		return nil
	}
	return w.gz.Close()
}

// Reader streams CMF user records in from JSONL, either gzip-compressed or
// plain; the format is detected from the stream's leading bytes. A reader
// over several parts reads them in order as one stream, each part detected
// on its own.
type Reader struct {
	gz *gzip.Reader // nil when reading uncompressed
	sc *bufio.Scanner

	// next opens the following part of a multi-part reader, nil once none
	// is left.
	next   func() (io.ReadCloser, error)
	closer io.Closer // the current part
}

// NewReader wraps r as a streaming CMF reader.
func NewReader(r io.Reader) (*Reader, error) {
	src, gz, err := openStream(r)
	if err != nil {
		return nil, err
	}
	return &Reader{gz: gz, sc: newScanner(src)}, nil
}

// NewPartsReader reads the n parts open yields, in order, as one stream of
// records. A part is opened when the one before it is exhausted, and closed
// as soon as it is. The caller's Close releases the part being read.
func NewPartsReader(n int, open func(i int) (io.ReadCloser, error)) (*Reader, error) {
	if n <= 0 {
		return nil, errors.New("cmf: no input parts")
	}
	i := 0
	r := &Reader{next: func() (io.ReadCloser, error) {
		if i >= n {
			return nil, nil
		}
		i++
		return open(i - 1)
	}}
	if err := r.advance(); err != nil {
		return nil, err
	}
	return r, nil
}

func newScanner(src io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(src)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	return sc
}

// advance closes the current part and opens the next one. It reports
// io.EOF-like exhaustion by leaving sc nil.
func (r *Reader) advance() error {
	if err := r.release(); err != nil {
		return err
	}
	if r.next == nil {
		r.sc = nil
		return nil
	}
	rc, err := r.next()
	if err != nil {
		return err
	}
	if rc == nil {
		r.sc, r.next = nil, nil
		return nil
	}
	src, gz, err := openStream(rc)
	if err != nil {
		rc.Close()
		return err
	}
	r.closer, r.gz, r.sc = rc, gz, newScanner(src)
	return nil
}

// release closes the current part of a multi-part reader.
func (r *Reader) release() error {
	var err error
	if r.gz != nil {
		err = r.gz.Close()
	}
	r.gz = nil
	if r.closer != nil {
		if cerr := r.closer.Close(); err == nil {
			err = cerr
		}
		r.closer = nil
	}
	return err
}

// openStream returns the decoded view of r, which is gzip-compressed when
// it starts with the gzip magic number and plain JSONL otherwise. The
// returned *gzip.Reader is nil for plain input.
func openStream(r io.Reader) (io.Reader, *gzip.Reader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(2)
	if err != nil && err != io.EOF {
		return nil, nil, fmt.Errorf("cmf: reading stream header: %w", err)
	}
	if len(magic) < 2 || magic[0] != 0x1f || magic[1] != 0x8b {
		return br, nil, nil
	}
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, nil, fmt.Errorf("cmf: opening gzip stream: %w", err)
	}
	return gz, gz, nil
}

// ReadUser reads and validates the next CMF user record. It returns io.EOF
// once the stream is exhausted.
func (r *Reader) ReadUser() (User, error) {
	for {
		if r.sc == nil {
			return User{}, io.EOF
		}
		if r.sc.Scan() {
			break
		}
		if err := r.sc.Err(); err != nil {
			return User{}, fmt.Errorf("cmf: reading user record: %w", err)
		}
		if r.next == nil {
			return User{}, io.EOF
		}
		if err := r.advance(); err != nil {
			return User{}, err
		}
	}
	var u User
	if err := json.Unmarshal(r.sc.Bytes(), &u); err != nil {
		return User{}, fmt.Errorf("cmf: decoding user record: %w", err)
	}
	if err := ValidateUser(u); err != nil {
		return User{}, err
	}
	return u, nil
}

// Close closes the gzip stream, if any, and the part being read of a
// multi-part reader. It never closes the reader of NewReader.
func (r *Reader) Close() error {
	if r.next != nil {
		r.next = nil
		return r.release()
	}
	if r.gz == nil {
		return nil
	}
	return r.gz.Close()
}

// CountUsers counts the user records in a CMF stream (gzip-compressed or
// plain) without decoding them, e.g. to size a progress bar before
// importing.
func CountUsers(r io.Reader) (int, error) {
	src, gz, err := openStream(r)
	if err != nil {
		return 0, err
	}
	if gz != nil {
		defer gz.Close()
	}
	sc := newScanner(src)
	n := 0
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			n++
		}
	}
	if err := sc.Err(); err != nil {
		return 0, fmt.Errorf("cmf: counting user records: %w", err)
	}
	return n, nil
}

// CountUsersParts counts the user records of the n parts open yields, as
// CountUsers does of one.
func CountUsersParts(n int, open func(i int) (io.ReadCloser, error)) (int, error) {
	total := 0
	for i := 0; i < n; i++ {
		rc, err := open(i)
		if err != nil {
			return 0, err
		}
		c, err := CountUsers(rc)
		rc.Close()
		if err != nil {
			return 0, err
		}
		total += c
	}
	return total, nil
}

// The organizations and roles files, read next to the users file.
const (
	OrganizationsFile = "organizations.cmf.jsonl"
	RolesFile         = "roles.cmf.jsonl"
)

// WriteOrganizations writes organizations.cmf.jsonl (uncompressed; see
// SPEC_NOTES.md open question 2).
func WriteOrganizations(w io.Writer, orgs []Organization) error {
	enc := json.NewEncoder(w)
	for _, o := range orgs {
		if err := enc.Encode(o); err != nil {
			return fmt.Errorf("cmf: writing organization %q: %w", o.SourceID, err)
		}
	}
	return nil
}

// ReadOrganizations reads organizations.cmf.jsonl in full.
func ReadOrganizations(r io.Reader) ([]Organization, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var out []Organization
	for sc.Scan() {
		var o Organization
		if err := json.Unmarshal(sc.Bytes(), &o); err != nil {
			return nil, fmt.Errorf("cmf: decoding organization record: %w", err)
		}
		out = append(out, o)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cmf: reading organizations: %w", err)
	}
	return out, nil
}

// WriteRoles writes roles.cmf.jsonl (uncompressed).
func WriteRoles(w io.Writer, roles []Role) error {
	enc := json.NewEncoder(w)
	for _, r := range roles {
		if err := enc.Encode(r); err != nil {
			return fmt.Errorf("cmf: writing role %q: %w", r.SourceID, err)
		}
	}
	return nil
}

// ReadRoles reads roles.cmf.jsonl in full.
func ReadRoles(r io.Reader) ([]Role, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var out []Role
	for sc.Scan() {
		var role Role
		if err := json.Unmarshal(sc.Bytes(), &role); err != nil {
			return nil, fmt.Errorf("cmf: decoding role record: %w", err)
		}
		out = append(out, role)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cmf: reading roles: %w", err)
	}
	return out, nil
}
