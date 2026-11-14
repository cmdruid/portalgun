package key

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
)

const stateVersion = 1

// MaxState is the largest saved state Decode accepts, in bytes. It is the
// most keys a state may hold, MaxNames names of MaxKeys each, times the most
// bytes one key takes: a key's JSON is at most 2048 (a payload of MaxPayload
// bytes, each spelled as two, as a quote or backslash is) + 253 (name) + 64
// (hash) + 32 (id) + about 200 (entry, with its largest numbers) + about 150
// (field names, quotes, commas, made and expires), which 3072 covers.
const (
	maxKeyJSON = 3072
	MaxState   = MaxNames * MaxKeys * maxKeyJSON
)

type stateFile struct {
	Version int        `json:"version"`
	Keys    []stateKey `json:"keys"`
}

type stateEntry struct {
	Generation uint64 `json:"generation"`
	Account    string `json:"account"`
	UID        uint32 `json:"uid"`
	Mode       string `json:"mode"`
	Dest       string `json:"dest"`
}

type stateKey struct {
	ID      string      `json:"id"`
	Hash    string      `json:"hash"`
	Name    string      `json:"name"`
	Entry   *stateEntry `json:"entry"`
	Payload string      `json:"payload"`
	Made    int64       `json:"made"`
	Expires int64       `json:"expires"`
}

// Encode returns the store in its one saved form: JSON with a version, keys
// in ascending order of ID, times in seconds since 1970, hashes in lower-case
// hexadecimal, and each key's Entry. It holds no secret.
func (s *Store) Encode() []byte {
	f := stateFile{Version: stateVersion, Keys: []stateKey{}}
	for h, k := range s.keys {
		e := k.Entry
		f.Keys = append(f.Keys, stateKey{
			ID: k.ID, Hash: hex.EncodeToString(h[:]), Name: k.Name,
			Entry:   &stateEntry{Generation: e.Generation, Account: e.Account, UID: e.UID, Mode: e.Mode, Dest: e.Dest},
			Payload: k.Payload, Made: k.Made, Expires: k.Expires,
		})
	}
	sort.Slice(f.Keys, func(i, j int) bool { return f.Keys[i].ID < f.Keys[j].ID })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// Nothing in stateFile can fail to encode.
	_ = enc.Encode(f)
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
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

// Decode reads what Encode wrote, strictly: at most MaxState bytes, no
// unknown field, nothing after the value, every field valid, no ID or hash
// twice, no more than MaxKeys keys of a name and MaxNames names, and one
// spelling only (what is read, saved again, is the same bytes). Every key
// must carry a valid Entry, or the whole file is refused. Anything else is
// ErrState, which never repeats the input.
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
	if f.Version != stateVersion {
		return nil, ErrState
	}
	s := NewStore()
	ids := map[string]bool{}
	perName := map[string]int{}
	for _, r := range f.Keys {
		h, ok := parseHash(r.Hash)
		if !ok || !validID(r.ID) || ids[r.ID] || !validName(r.Name) || r.Entry == nil || !validPayload(r.Payload) {
			return nil, ErrState
		}
		e := Entry{Generation: r.Entry.Generation, Account: r.Entry.Account, UID: r.Entry.UID, Mode: r.Entry.Mode, Dest: r.Entry.Dest}
		if !e.Valid() || r.Made < 0 || (r.Expires != 0 && r.Expires <= r.Made) {
			return nil, ErrState
		}
		if _, dup := s.keys[h]; dup {
			return nil, ErrState
		}
		perName[r.Name]++
		if perName[r.Name] > MaxKeys || len(perName) > MaxNames {
			return nil, ErrState
		}
		ids[r.ID] = true
		s.keys[h] = Key{ID: r.ID, Name: r.Name, Entry: e, Made: r.Made, Expires: r.Expires, Payload: r.Payload}
	}
	if !bytes.Equal(s.Encode(), b) {
		return nil, ErrState
	}
	return s, nil
}
