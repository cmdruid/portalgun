package red

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	statedir "github.com/cmdruid/portalgun/internal/state"
)

// defaultStatusEvery is ServiceConfig.StatusEvery's default.
const defaultStatusEvery = time.Minute

// recorder owns the status records on disk (SPEC §7): one bounded file for
// each blue in the file in force, named by recordName. Red itself
// (the router) never touches the disk; it reports changes through mark and
// gives its notes when asked.
//
// A hostile machine can make its notes change as often as it can open a tunnel
// or send a report, so every reason to write shares one budget for each
// machine: a record is written at once if none was written in the last
// `every`, and otherwise not until that time has passed, when what is
// written is the newest. Changes that arrive in between cost nothing. At
// shutdown every record with a change waiting is written once.
type recorder struct {
	dir   *statedir.Dir
	r     *Red
	clock clock.Clock
	every time.Duration
	log   *slog.Logger

	mu        sync.Mutex
	dirty     map[signed.PublicKey]struct{}
	last      map[signed.PublicKey]time.Duration // clock.Elapsed at the last write
	attempted map[signed.PublicKey]struct{}      // keys whose record has been looked at
}

func newRecorder(dir *statedir.Dir, c clock.Clock, every time.Duration, log *slog.Logger) *recorder {
	return &recorder{
		dir: dir, clock: c, every: every, log: log,
		dirty:     make(map[signed.PublicKey]struct{}),
		last:      make(map[signed.PublicKey]time.Duration),
		attempted: make(map[signed.PublicKey]struct{}),
	}
}

// mark notes that the notes of key changed. It is Config.OnNote: it takes a
// lock for a moment and does no I/O.
func (w *recorder) mark(key signed.PublicKey) {
	w.mu.Lock()
	w.dirty[key] = struct{}{}
	w.mu.Unlock()
}

// flush writes the records that have a change waiting and whose budget has
// come. With force it ignores the budget (at shutdown).
func (w *recorder) flush(force bool) {
	now := w.clock.Elapsed()
	var due []signed.PublicKey
	w.mu.Lock()
	for key := range w.dirty {
		if at, ok := w.last[key]; force || !ok || now-at >= w.every {
			due = append(due, key)
			delete(w.dirty, key)
			w.last[key] = now
		}
	}
	w.mu.Unlock()
	for _, key := range due {
		w.write(key)
	}
}

// write writes the record of key from red's notes now, or removes it if the
// machine is no longer in the file.
func (w *recorder) write(key signed.PublicKey) {
	n, ok := w.r.Note(key)
	if !ok {
		_ = w.dir.Remove(recordName(key))
		return
	}
	rec := record{Format: recordFormat, LastConnected: statusOf(n).LastConnected}
	if len(n.Report) > 0 {
		rec.Report = n.Report
	}
	b, err := rec.marshal()
	if err == nil {
		err = w.dir.Write(recordName(key), b)
	}
	if err != nil {
		w.log.Warn("a status record could not be written")
	}
}

// sync restores the notes of machines whose record has not been looked at yet,
// and removes the records of machines that are no longer in the file in force.
// A record that does not parse strictly, or whose report is not its machine's
// own, is ignored and removed. The service calls it when it starts and after
// each file is loaded.
func (w *recorder) sync() {
	keys := w.r.Keys()
	inFile := make(map[string]signed.PublicKey, len(keys))
	for _, key := range keys {
		inFile[recordName(key)] = key
	}
	for _, key := range keys {
		w.mu.Lock()
		_, done := w.attempted[key]
		w.attempted[key] = struct{}{}
		w.mu.Unlock()
		if !done {
			w.restore(key)
		}
	}
	w.mu.Lock()
	for key := range w.attempted {
		if _, ok := inFile[recordName(key)]; !ok {
			delete(w.attempted, key)
			delete(w.last, key)
			delete(w.dirty, key)
		}
	}
	w.mu.Unlock()
	entries, err := os.ReadDir(w.dir.Path())
	if err != nil {
		w.log.Warn("the status records could not be listed")
		return
	}
	for _, e := range entries {
		if _, ok := inFile[e.Name()]; !ok {
			_ = os.RemoveAll(filepath.Join(w.dir.Path(), e.Name()))
		}
	}
}

// restore seeds red's notes of key from its record, if there is a good one.
func (w *recorder) restore(key signed.PublicKey) {
	name := recordName(key)
	b, err := w.dir.Read(name, int64(maxRecord))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var rec *record
	if err == nil {
		rec, err = parseRecord(b)
	}
	if err != nil {
		_ = w.dir.Remove(name)
		return
	}
	var last time.Time
	if rec.LastConnected > 0 {
		last = time.Unix(rec.LastConnected, 0)
	}
	var report []byte
	if len(rec.Report) > 0 {
		report = rec.Report
	}
	if !w.r.Restore(key, last, report) {
		_ = w.dir.Remove(name)
	}
}

// statusDocument builds the answer to a status request: red's notes about every machine in
// the file in force (none before a first file has been loaded), with the time
// from its clock.
func (s *service) statusDocument() ([]byte, error) {
	notes := s.r.Notes()
	st := push.Status{Format: push.StatusFormat, Time: max(s.cfg.Clock.Now().Unix(), 1), Portals: []push.PortalStatus{}}
	for _, n := range notes {
		if len(st.Portals) == push.MaxStatusPortals {
			// The document lists at most MaxStatusPortals machines, the ones
			// whose keys come first.
			s.log.Warn("the status document leaves out machines beyond its limit")
			break
		}
		st.Portals = append(st.Portals, statusOf(n))
	}
	// If the document would exceed MaxStatus, FitStatus leaves out reports,
	// largest first, until it fits: the admin sees those machines as having
	// no report.
	return push.FitStatus(&st)
}
