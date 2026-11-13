package link

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

const stateVersion = 1

type stateFile struct {
	Version  int            `json:"version"`
	Links    []stateLink    `json:"links"`
	Sessions []stateSession `json:"sessions"`
}

// stateEntry is an Entry. A link or session saved without one is refused.
type stateEntry struct {
	Generation uint64 `json:"generation"`
	Account    string `json:"account"`
	UID        uint32 `json:"uid"`
}

func stateEntryOf(e Entry) *stateEntry {
	return &stateEntry{Generation: e.Generation, Account: e.Account, UID: e.UID}
}

func (e *stateEntry) entry() (Entry, bool) {
	if e == nil {
		return Entry{}, false
	}
	x := Entry{Generation: e.Generation, Account: e.Account, UID: e.UID}
	return x, x.Valid()
}

type stateLink struct {
	ID        string      `json:"id"`
	Hash      string      `json:"hash"`
	Name      string      `json:"name"`
	Entry     *stateEntry `json:"entry"`
	Payload   string      `json:"payload"`
	Made      int64       `json:"made"`
	Expires   int64       `json:"expires"`
	UsesLeft  int         `json:"uses_left"`
	SessionNS int64       `json:"session_ns"`
	IdleNS    int64       `json:"idle_ns"`
}

type stateSession struct {
	ID      string      `json:"id"`
	Link    string      `json:"link"`
	Hash    string      `json:"hash"`
	Name    string      `json:"name"`
	Entry   *stateEntry `json:"entry"`
	Payload string      `json:"payload"`
	Made    int64       `json:"made"`
	Expires int64       `json:"expires"`
	Last    int64       `json:"last"`
	IdleNS  int64       `json:"idle_ns"`
}

func (s *Store) encode() ([]byte, error) {
	f := stateFile{Version: stateVersion, Links: []stateLink{}, Sessions: []stateSession{}}
	for h, l := range s.links {
		f.Links = append(f.Links, stateLink{
			ID: string(l.ID), Hash: hex.EncodeToString(h[:]), Name: l.Name.String(), Entry: stateEntryOf(l.Entry),
			Payload: l.Payload, Made: l.Made.Unix(), Expires: l.Expires.Unix(),
			UsesLeft: l.UsesLeft, SessionNS: int64(l.Session), IdleNS: int64(l.Idle),
		})
	}
	for h, r := range s.sessions {
		f.Sessions = append(f.Sessions, stateSession{
			ID: string(r.ID), Link: string(r.Link), Hash: hex.EncodeToString(h[:]),
			Name: r.Name.String(), Entry: stateEntryOf(r.Entry), Payload: r.Payload, Made: r.Made.Unix(),
			Expires: r.Expires.Unix(), Last: r.Last.Unix(), IdleNS: int64(r.Idle),
		})
	}
	sort.Slice(f.Links, func(i, j int) bool { return f.Links[i].ID < f.Links[j].ID })
	sort.Slice(f.Sessions, func(i, j int) bool { return f.Sessions[i].ID < f.Sessions[j].ID })
	return json.Marshal(f)
}

func parseHash(s string) (Hash, bool) {
	var h Hash
	if len(s) != 2*len(h) || !isLowerHex(s) {
		return h, false
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return h, false
	}
	return h, true
}

func parseName(s string) (names.Name, bool) {
	n, err := names.Parse(s)
	if err != nil || n.String() != s {
		return names.Name{}, false
	}
	return n, true
}

func decode(b []byte) (*Store, error) {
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
	if f.Version != stateVersion {
		return nil, ErrState
	}
	s := NewStore()
	linkIDs := map[ID]bool{}
	for _, l := range f.Links {
		h, ok := parseHash(l.Hash)
		name, nok := parseName(l.Name)
		e, eok := l.Entry.entry()
		id := ID(l.ID)
		if !ok || !nok || !eok || !id.Valid() || linkIDs[id] {
			return nil, ErrState
		}
		if _, dup := s.links[h]; dup {
			return nil, ErrState
		}
		if l.UsesLeft < 0 || l.UsesLeft > MaxUses || !validPayload(l.Payload) || l.SessionNS <= 0 || l.IdleNS <= 0 {
			return nil, ErrState
		}
		linkIDs[id] = true
		s.links[h] = Link{
			ID: id, Name: name, Entry: e, Payload: l.Payload,
			Made: time.Unix(l.Made, 0).UTC(), Expires: time.Unix(l.Expires, 0).UTC(),
			UsesLeft: l.UsesLeft, Session: time.Duration(l.SessionNS), Idle: time.Duration(l.IdleNS),
		}
	}
	sessIDs := map[ID]bool{}
	for _, r := range f.Sessions {
		h, ok := parseHash(r.Hash)
		name, nok := parseName(r.Name)
		e, eok := r.Entry.entry()
		id, lid := ID(r.ID), ID(r.Link)
		if !ok || !nok || !eok || !id.Valid() || !lid.Valid() || sessIDs[id] {
			return nil, ErrState
		}
		if _, dup := s.sessions[h]; dup {
			return nil, ErrState
		}
		if r.IdleNS <= 0 || !validPayload(r.Payload) {
			return nil, ErrState
		}
		sessIDs[id] = true
		s.sessions[h] = sessionRec{
			Session: Session{
				ID: id, Link: lid, Name: name, Entry: e, Payload: r.Payload,
				Made: time.Unix(r.Made, 0).UTC(), Expires: time.Unix(r.Expires, 0).UTC(), Last: time.Unix(r.Last, 0).UTC(),
			},
			Idle: time.Duration(r.IdleNS),
		}
	}
	return s, nil
}
