package link

import (
	"bytes"
	"encoding/json"
	"io"
	"sort"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// stateVersion is the version of the links file this program writes and
// reads (SPEC §6, "Proposed for phase N", N-21).
const stateVersion = 3

type stateFile struct {
	Version   int            `json:"version"`
	LinksFrom int64          `json:"links_from,omitempty"`
	Confirmed int64          `json:"confirmed,omitempty"`
	Spent     []stateSpent   `json:"spent"`
	Sessions  []stateSession `json:"sessions"`
}

// stateSpent is a record of a link's spent uses, by its token's hash.
type stateSpent struct {
	Hash  string `json:"hash"`
	Used  int    `json:"used"`
	Until int64  `json:"until"`
}

type stateSession struct {
	ID      string       `json:"id"`
	Link    string       `json:"link"`
	Hash    string       `json:"hash"`
	Name    string       `json:"name"`
	Access  grant.Access `json:"access"`
	Port    int          `json:"port,omitempty"`
	Socket  string       `json:"socket,omitempty"`
	Payload string       `json:"payload"`
	Made    int64        `json:"made"`
	Expires int64        `json:"expires"`
	Last    int64        `json:"last"`
	Idle    int64        `json:"idle"` // seconds
}

func (s *Store) encode() ([]byte, error) {
	f := stateFile{Version: stateVersion, LinksFrom: s.linksFrom, Confirmed: s.confirmed, Spent: []stateSpent{}, Sessions: []stateSession{}}
	for h, r := range s.spent {
		f.Spent = append(f.Spent, stateSpent{Hash: h.Text(), Used: r.Used, Until: r.Until})
	}
	for h, r := range s.sessions {
		f.Sessions = append(f.Sessions, stateSession{
			ID: string(r.ID), Link: string(r.Link), Hash: h.Text(), Name: r.Name.String(),
			Access: r.Place.Access, Port: r.Place.Port, Socket: r.Place.Socket, Payload: r.Payload,
			Made: r.Made.Unix(), Expires: r.Expires.Unix(), Last: r.Last.Unix(), Idle: int64(r.Idle / time.Second),
		})
	}
	sort.Slice(f.Spent, func(i, j int) bool { return f.Spent[i].Hash < f.Spent[j].Hash })
	sort.Slice(f.Sessions, func(i, j int) bool { return f.Sessions[i].ID < f.Sessions[j].ID })
	out := canonical(f)
	if len(out) > MaxState {
		return nil, ErrState
	}
	return out, nil
}

// canonical writes f with HTML escaping off and no line feed after: the one
// spelling Decode accepts.
func canonical(f stateFile) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// Nothing in stateFile can fail to encode.
	_ = enc.Encode(f)
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

func parseName(s string) (names.Name, bool) {
	n, err := names.Parse(s)
	if err != nil || n.String() != s {
		return names.Name{}, false
	}
	return n, true
}

// validPlace reports whether p could be where a link name led: a restricted
// portal, and exactly one of a port from 1 to 65535 and a socket path.
func validPlace(p Place) bool {
	if !p.Access.Restricted() {
		return false
	}
	if p.Socket != "" {
		return p.Port == 0 && grant.ValidSocketPath(p.Socket)
	}
	return p.Port >= 1 && p.Port <= 65535
}

func decode(b []byte) (*Store, error) {
	if len(b) > MaxState {
		return nil, ErrState
	}
	// The version first, read leniently, so that a file of another version
	// is told apart from one that is not valid.
	var v struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(b, &v); err != nil || v.Version < 1 {
		return nil, ErrState
	}
	if v.Version != stateVersion {
		return nil, ErrVersion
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
	if f.Spent == nil || f.Sessions == nil || len(f.Spent) > MaxSpent || f.LinksFrom < 0 || f.Confirmed < 0 {
		return nil, ErrState
	}
	s := NewStore()
	s.linksFrom, s.confirmed = f.LinksFrom, f.Confirmed
	for _, r := range f.Spent {
		h, ok := ParseHash(r.Hash)
		if !ok || r.Used < 1 || r.Used > MaxUses || r.Until < 1 {
			return nil, ErrState
		}
		if _, dup := s.spent[h]; dup {
			return nil, ErrState
		}
		s.spent[h] = spentRec{Used: r.Used, Until: r.Until}
	}
	ids := map[ID]bool{}
	for _, r := range f.Sessions {
		h, ok := ParseHash(r.Hash)
		name, nok := parseName(r.Name)
		id, lid := ID(r.ID), ID(r.Link)
		place := Place{Access: r.Access, Port: r.Port, Socket: r.Socket}
		if !ok || !nok || !id.Valid() || !lid.Valid() || ids[id] || !validPlace(place) || !grant.ValidPayload(r.Payload) {
			return nil, ErrState
		}
		if r.Made < 0 || r.Expires < 0 || r.Last < 0 || r.Idle < 1 || r.Idle > grant.MaxLinkSession {
			return nil, ErrState
		}
		if _, dup := s.sessions[h]; dup {
			return nil, ErrState
		}
		ids[id] = true
		s.sessions[h] = sessionRec{
			Session: Session{
				ID: id, Link: lid, Name: name, Place: place, Payload: r.Payload,
				Made: time.Unix(r.Made, 0).UTC(), Expires: time.Unix(r.Expires, 0).UTC(), Last: time.Unix(r.Last, 0).UTC(),
			},
			Idle: time.Duration(r.Idle) * time.Second,
		}
	}
	if again, err := s.encode(); err != nil || !bytes.Equal(again, b) {
		return nil, ErrState
	}
	return s, nil
}
