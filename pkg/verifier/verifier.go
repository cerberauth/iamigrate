// Package verifier checks, at a user's first sign-in on a target, the
// passwords the import couldn't carry: it reads the table an import wrote and
// answers the target's login hook.
package verifier

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/cerberauth/iamigrate/pkg/connector"
	iamhash "github.com/cerberauth/iamigrate/pkg/hash"
)

// Write writes entries to w, one JSON object per line.
func Write(w io.Writer, entries []connector.VerifierEntry) error {
	enc := json.NewEncoder(w)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			return fmt.Errorf("verifier: writing %s: %w", e.SourceID, err)
		}
	}
	return nil
}

// Table is the accounts whose passwords are checked at sign-in, by identifier.
type Table struct {
	entries []connector.VerifierEntry
	byID    map[string][]int
}

// Read reads a table Write wrote.
func Read(r io.Reader) (*Table, error) {
	t := &Table{byID: map[string][]int{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var e connector.VerifierEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("verifier: line %d: %w", len(t.entries)+1, err)
		}
		t.entries = append(t.entries, e)
		for _, id := range e.Identifiers {
			key := strings.ToLower(id)
			t.byID[key] = append(t.byID[key], len(t.entries)-1)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("verifier: %w", err)
	}
	return t, nil
}

// Entries returns every account of the table.
func (t *Table) Entries() []connector.VerifierEntry { return t.entries }

// Check returns the account identifier signs in to with password. A blocked
// account matches nothing.
func (t *Table) Check(identifier, password string) (connector.VerifierEntry, bool) {
	for _, i := range t.byID[strings.ToLower(identifier)] {
		e := t.entries[i]
		if e.Profile.Blocked {
			continue
		}
		for _, p := range e.Passwords {
			// A hash that can't be verified matches nothing.
			if ok, err := iamhash.Verify(p, password); err == nil && ok {
				return e, true
			}
		}
	}
	return connector.VerifierEntry{}, false
}
