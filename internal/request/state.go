package request

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

const stateVersion = 1

type stateFile struct {
	Version  int             `json:"version"`
	Requests []grant.Request `json:"requests"`
}

// Encode returns the store in its one saved form: JSON with a version and
// the requests in ascending order of identifier, each as a report holds it.
func (s *Store) Encode() ([]byte, error) {
	b, err := json.Marshal(stateFile{Version: stateVersion, Requests: s.List()})
	if err != nil {
		return nil, ErrState
	}
	return b, nil
}

// Decode reads what Encode wrote, strictly: at most MaxState bytes, no
// unknown field, nothing after the value, the version Encode writes, and
// requests that together pass the rules of a report's requests (at most 16,
// in ascending order of identifier, no identifier twice, each identifier 32
// lower-case hexadecimal digits, a valid name in its one spelling, a port
// from 1024 to 65535, mode open or link, an asker who can be a name's
// account, made at least 1, at most four from one number) and Add's rule
// that no name is asked for twice. Anything else is ErrState, which never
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
	if f.Version != stateVersion || f.Requests == nil || !validList(f.Requests) {
		return nil, ErrState
	}
	s := NewStore()
	for _, q := range f.Requests {
		s.byID[q.ID] = q
	}
	return s, nil
}

// validList is the rule of what a store may hold, as a list in ascending
// order of identifier.
func validList(qs []grant.Request) bool {
	if len(qs) > MaxPending {
		return false
	}
	perUID := map[uint32]int{}
	asked := map[string]bool{}
	for i, q := range qs {
		if !lowerHex32(q.ID) || (i > 0 && q.ID <= qs[i-1].ID) {
			return false
		}
		n, err := names.Parse(q.Name)
		if err != nil || n.String() != q.Name || asked[q.Name] {
			return false
		}
		asked[q.Name] = true
		if q.Port < MinPort || q.Port > MaxPort || (q.Mode != grant.ModeOpen && q.Mode != grant.ModeLink) ||
			!ValidAsker(q.Account) || q.Made < 1 {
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
