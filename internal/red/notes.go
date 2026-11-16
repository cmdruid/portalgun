package red

import (
	"bytes"
	"sort"
	"time"

	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
)

// Note is what red knows about one machine in the file in force: its own
// notes, not the machine's word. Only Report is the machine's, and it is signed
// by the machine; red cannot alter it.
type Note struct {
	// Key is the machine's key.
	Key signed.PublicKey
	// Connected says whether the machine's tunnel is up now.
	Connected bool
	// LastConnected is when the tunnel was last up: now while it is
	// connected, the time it ended otherwise; the zero time if red has never
	// seen the machine.
	LastConnected time.Time
	// Displaced counts how many times a second tunnel from the same key has
	// replaced a live tunnel of this machine since red started, at most
	// push.MaxDisplaced.
	Displaced int
	// Report is the envelope of the machine's newest report, as the machine
	// sent it, or nil.
	Report []byte
}

// note is what red keeps for a machine in the file, whether or not it is
// connected. Guarded by state.mu. Nothing here is written to disk by red
// itself: the service takes Notes and writes its records.
type note struct {
	last      time.Time // when the tunnel ended; unused while it is up
	displaced int
	report    []byte
}

// noteOf returns the Note of key. The caller holds s.mu. ok is false if key
// has no notes.
func (s *state) noteOf(key signed.PublicKey) (Note, bool) {
	n := s.notes[key]
	if n == nil {
		return Note{}, false
	}
	out := Note{Key: key, LastConnected: n.last, Displaced: n.displaced, Report: bytes.Clone(n.report)}
	if _, up := s.portals[key]; up {
		out.Connected = true
		out.LastConnected = s.cfg.Clock.Now()
	}
	return out, true
}

// keys returns the keys of the file in force, ascending by text.
func (s *state) keys() []signed.PublicKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	out := make([]signed.PublicKey, 0, len(s.file.grants))
	for k := range s.file.grants {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// Keys returns the machine keys of the file in force, in ascending order of
// their text.
func (r *Red) Keys() []signed.PublicKey { return r.impl.keys() }

// Notes returns red's notes about every machine in the file in force,
// connected or not, in ascending order of the keys' text. A machine red has
// never seen has a Note with no report and a zero LastConnected. Report
// slices are copies. Notes are kept in memory only; see Restore.
func (r *Red) Notes() []Note {
	s := r.impl
	keys := s.keys()
	out := make([]Note, 0, len(keys))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if s.file == nil || s.file.grants[k] == nil {
			continue // a file was loaded meanwhile
		}
		n, ok := s.noteOf(k)
		if !ok {
			n = Note{Key: k}
		}
		out = append(out, n)
	}
	return out
}

// Note returns red's notes about the machine with this key; ok is false if it
// is not in the file in force.
func (r *Red) Note(key signed.PublicKey) (Note, bool) {
	s := r.impl
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil || s.file.grants[key] == nil {
		return Note{}, false
	}
	n, ok := s.noteOf(key)
	if !ok {
		n = Note{Key: key}
	}
	return n, true
}

// Restore seeds the notes of a machine in the file in force with what an
// earlier run of red knew: when it was last connected and its newest report.
// It fills only what red does not know yet: a non-zero last is taken if the
// machine has none; a report is taken if the machine has none and it is a
// report signed by the machine's own key and about that key. It returns false
// if key is not in the file or a non-nil report is refused (nothing is then
// seeded). The displaced count is not restored: it counts from when red
// started.
func (r *Red) Restore(key signed.PublicKey, last time.Time, report []byte) bool {
	s := r.impl
	if report != nil && !reportFrom(report, key) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil || s.file.grants[key] == nil {
		return false
	}
	n := s.notes[key]
	if n == nil {
		n = &note{}
		s.notes[key] = n
	}
	if n.last.IsZero() {
		n.last = last
	}
	if n.report == nil && report != nil {
		n.report = bytes.Clone(report)
	}
	return true
}

// statusOf converts a Note to its entry in the status document.
func statusOf(n Note) push.PortalStatus {
	last := int64(0)
	if !n.LastConnected.IsZero() {
		last = max(n.LastConnected.Unix(), 1)
	}
	p := push.PortalStatus{PortalKey: n.Key.String(), Connected: n.Connected, LastConnected: last, Displaced: min(n.Displaced, push.MaxDisplaced)}
	if len(n.Report) > 0 {
		p.Report = n.Report
	}
	return p
}
