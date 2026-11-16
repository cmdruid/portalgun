package request

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// The saved forms. Version 1 holds requests of the old shape only (a name, a
// port, open or link); version 2 is written only while some request needs
// more (no name, a socket, a route, key access).
const (
	stateVersion1 = 1
	stateVersion2 = 2
)

type stateFile struct {
	Version  int             `json:"version"`
	Requests []grant.Request `json:"requests"`
}

// needsVersion2 reports whether q holds something version 1 has no place for.
func needsVersion2(q grant.Request) bool {
	return q.Name == "" || q.Socket != "" || q.Route != nil || (q.Mode != grant.ModeOpen && q.Mode != grant.ModeLink)
}

// Encode returns the store in its saved form: JSON with a version and the
// requests in ascending order of identifier, each as a report holds it. The
// version is 1, as before phase M, unless some request needs version 2.
func (s *Store) Encode() ([]byte, error) {
	version := stateVersion1
	list := s.List()
	for _, q := range list {
		if needsVersion2(q) {
			version = stateVersion2
		}
	}
	b, err := json.Marshal(stateFile{Version: version, Requests: list})
	if err != nil {
		return nil, ErrState
	}
	return b, nil
}

// Decode reads what Encode wrote, strictly: at most MaxState bytes, no
// unknown field, nothing after the value, version 1 or 2, and
// requests that together pass the rules of a report's requests (at most 16,
// in ascending order of identifier, no identifier twice, each identifier 32
// lower-case hexadecimal digits, a valid name in its one spelling, a port
// from 1024 to 65535, mode open or link, an asker who can be a name's
// account, made at least 1, at most four from one number) and Add's rule
// that no name is asked for twice. In version 2 a request may instead have no
// name, a socket (named after its asker) in place of a port, any of the four
// modes and a route exactly with key access, under AddSpec's rules (a
// destination asked for twice is read, as Add may have saved it). Anything else is ErrState, which never
// repeats the input.
func Decode(b []byte) (*Store, error) {
	if len(b) > MaxState {
		return nil, ErrState
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var f stateFile
	if err := dec.Decode(&f); err != nil {
		return nil, ErrState
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrState
	}
	if (f.Version != stateVersion1 && f.Version != stateVersion2) || f.Requests == nil || !validList(f.Requests, f.Version == stateVersion2) {
		return nil, ErrState
	}
	s := NewStore()
	new2 := false
	for _, q := range f.Requests {
		s.byID[q.ID] = q
		new2 = new2 || needsVersion2(q)
	}
	if f.Version == stateVersion2 && !new2 {
		// Version 2 is written only while a request needs it.
		return nil, ErrState
	}
	return s, nil
}

// validList is the rule of what a store may hold, as a list in ascending
// order of identifier.
func validList(qs []grant.Request, v2 bool) bool {
	if len(qs) > MaxPending {
		return false
	}
	perUID := map[uint32]int{}
	asked := map[string]bool{}
	for i, q := range qs {
		if !lowerHex32(q.ID) || (i > 0 && q.ID <= qs[i-1].ID) {
			return false
		}
		if q.Name != "" || !v2 {
			n, err := names.Parse(q.Name)
			if err != nil || n.String() != q.Name || asked[q.Name] {
				return false
			}
			asked[q.Name] = true
		}
		if v2 {
			if check(&qs[i]) != nil {
				return false
			}
		} else if q.Port < MinPort || q.Port > MaxPort || (q.Mode != grant.ModeOpen && q.Mode != grant.ModeLink) ||
			q.Socket != "" || q.Route != nil {
			return false
		}
		if !ValidAsker(q.Account) || q.Made < 1 {
			return false
		}
		perUID[q.Account.UID]++
		if perUID[q.Account.UID] > MaxPerAccount {
			return false
		}
	}
	return true
}

func lowerHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
