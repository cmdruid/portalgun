package blue

import (
	"bytes"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// failingAll makes every write of blue to its state directory fail while
// fail is set: the filesystem holding blue's state is full.
func failingAll(fail *atomic.Bool) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if fail.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	}
}

// grantAlarmActive reports whether the cause of the "grant unsaved" alarm
// was present when blue last looked.
func grantAlarmActive(p *portal) bool {
	p.amu.Lock()
	defer p.amu.Unlock()
	return p.alarmStates[alarmGrant].state.active
}

// recordedSerial is the serial number of the grant the memory file in p's
// state directory records.
func recordedSerial(t *testing.T, p *portal) int64 {
	t.Helper()
	m, err := readMemory(p.cfg.State)
	if err != nil {
		t.Fatal(err)
	}
	return m.Grant.Serial
}

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14): with nothing in the state directory writable, a grant that
// raises a link name's generation, removes a name and adds one takes effect
// at once: the ended session's cookie no longer works and its WebSocket is
// closed, the removed name is no longer served, the added name is served,
// the report holds the new serial and no refusal, and "grant unsaved" is
// raised and delivered; the memory file still records the old grant. A grant
// with a lower serial than the unsaved one in force is refused. Making a
// link and counting a link's use are still refused. Once saving works, the
// next pass records the grant, the log says so and the alarm's cause clears.
func TestGrantUnsavedTakesEffect(t *testing.T) {
	var fail atomic.Bool
	w := startLife(t, failingAll(&fail))
	const added = "new.example.test"
	b := mustName(t, linkHostB)
	_, unusedB := w.makeLink(t, linkHostB, link.DefaultOptions())
	_, usedB := w.makeLink(t, linkHostB, link.DefaultOptions())
	cookie := w.confirm(t, linkHostB, usedB)
	o := w.open(t, linkHostB, cookie)
	// A link of the name the grant leaves as it is, its page shown, for a
	// use that cannot be counted.
	_, keep := w.makeLink(t, linkHost, link.DefaultOptions())
	w.showPage(t, linkHost, keep)
	old := w.serial
	before := w.blue.Status()
	p := w.blue.impl

	fail.Store(true)
	next := entriesWith(w.entries, linkHostB, func(e *grant.Entry) bool { e.Generation = 2; return true })
	next = entriesWith(next, openHost, func(*grant.Entry) bool { return false })
	next = append(next, static(added, grant.ModeOpen, w.entries[2].Port))
	w.sendAccepted(t, next, nil)

	if l, s := w.linkLives(t, b, unusedB, cookie); l || s {
		t.Fatalf("after the unsaved grant: link usable %v, session live %v", l, s)
	}
	if st := w.statusWith(t, linkHostB, "/", cookie); st != http.StatusUnauthorized {
		t.Fatalf("the ended session's cookie: %d", st)
	}
	o.closed(t, w)
	w.waitServing(linkHost, linkHostB, added)
	if _, err := w.dialTLS(ctxWithin(t), openHost); !isSilentRefusal(err) {
		t.Fatalf("the removed name's handshake: %v; want refused", err)
	}
	if st := w.statusWith(t, added, "/"); st != http.StatusOK {
		t.Fatalf("the added name: %d", st)
	}
	s := w.blue.Status()
	if s.Refused != before.Refused || s.LastRefusal != nil {
		t.Fatalf("an unsaved grant counted as refused: %d, %+v", s.Refused, s.LastRefusal)
	}
	if r := p.currentReport(); r.Grant == nil || r.Grant.Serial != w.serial || r.LastRefusal != nil {
		t.Fatalf("reported %+v, last refusal %+v", r.Grant, r.LastRefusal)
	}
	if raised(w.log, alarmGrant, grantUnsaved) != 1 || w.log.count(logGrantUnsaved) != 1 {
		t.Fatalf("not alarmed or logged once: %q", w.log.all())
	}
	testutil.Eventually(t, within, "the alarm delivered", func() bool { return w.sink.count("portal-blue alarm: grant unsaved") == 1 })
	if got := recordedSerial(t, p); got != old {
		t.Fatalf("the memory file records serial %d; want the old %d", got, old)
	}

	// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the
	// owner on 2026-11-14): the serial floor in memory is the unsaved
	// grant's: the grant recorded on disk, sent again, is refused.
	w.sendEnvelope(grantFor(t, w.admin, w.keys.Portal, old, w.entries, nil))
	testutil.Eventually(t, within, "the lower serial refused", func() bool { return w.blue.Status().Refused == before.Refused+1 })
	if r := w.blue.Status().LastRefusal; r == nil || r.Serial != old || r.Reason != grant.ErrSerialLower.Error() {
		t.Fatalf("the refusal: %+v", r)
	}
	if g := p.inForce(); g == nil || g.Serial != w.serial {
		t.Fatal("the lower serial displaced the grant in force")
	}

	// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the
	// owner on 2026-11-14): what must be saved first still does not happen.
	if _, err := w.blue.NewLink(selfUID, mustName(t, linkHost), link.DefaultOptions()); !errors.Is(err, ErrLinkNotSaved) {
		t.Fatalf("NewLink while nothing can be saved: %v", err)
	}
	confirmTryLater(t, w, keep)

	// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the
	// owner on 2026-11-14): once saving works, the next pass records the
	// grant in force, says so, and the alarm's cause clears.
	fail.Store(false)
	testutil.Eventually(t, within, "the grant recorded", func() bool { return w.log.count(logGrantRecorded) == 1 })
	if got := recordedSerial(t, p); got != w.serial {
		t.Fatalf("the memory file records serial %d; want %d", got, w.serial)
	}
	testutil.Eventually(t, within, "the alarm's cause cleared", func() bool { return !grantAlarmActive(p) })
}

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14): with nothing writable, a grant that raises a key name's
// generation refuses the old key at the edge at once (the service sees
// nothing) and raises "grant unsaved"; no key can be made. If blue restarts
// while saving still fails, it starts with what is on disk, the old grant
// and the old key, which works again: that is the window the rule accepts,
// until red delivers the newer grant again, which ends the key again. Once
// saving works the next pass records the grant and the ending, and a
// restart then starts with the new grant, the key still ended.
func TestGrantUnsavedAcrossRestart(t *testing.T) {
	var fail atomic.Bool
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	opts := func(o *fixtureOpts) {
		failingAll(&fail)(o)
		also(func(c *Config) { c.LinksEvery = 10 * time.Millisecond })(o)
	}
	w.startOn(s, c, opts)
	base := keyedEntry(keyPort, grant.ModeKey, w.port, "", grant.Account{Name: "svc", UID: ownerUID}, portRoute)
	w.sendAccepted(t, []grant.Entry{base}, nil)
	old := w.serial
	k := w.newKey(t, keyPort, 0, "")
	name := mustName(t, keyPort)
	refused := func(what string) {
		t.Helper()
		before := w.portSvc.count()
		resp, body := w.keyStatus(t, keyPort, k.Key, portRoute)
		wantKeyRefusal(t, what, resp, body)
		if w.portSvc.count() != before {
			t.Fatalf("%s: the key reached the service", what)
		}
	}

	fail.Store(true)
	raisedGen := base
	raisedGen.KeyGeneration = 2
	newer := grantFor(t, w.admin, w.keys.Portal, old+1, []grant.Entry{raisedGen}, nil)
	w.serial = old + 1
	w.sendEnvelope(newer)
	testutil.Eventually(t, within, "the grant in force", func() bool { return w.blue.Status().Grant.Serial == old+1 })
	refused("a key the unsaved grant ended")
	if raised(w.log, alarmGrant, grantUnsaved) != 1 {
		t.Fatalf("not alarmed: %q", w.log.all())
	}
	if _, err := w.blue.NewKey(w.socks.me, name, 0, ""); !errors.Is(err, ErrKeyNotSaved) {
		t.Fatalf("NewKey while nothing can be saved: %v", err)
	}

	// Blue stops while saving still fails: one more attempt, logged.
	w.stop()
	if w.log.count(logGrantUnsavedFinal) != 1 {
		t.Fatalf("the final attempt not logged: %q", w.log.all())
	}
	// The window: the restarted blue holds the old grant and the old key
	// until red sends the newer grant again.
	w.restart(t, s, c, keyPort, opts)
	if g := w.blue.impl.inForce(); g == nil || g.Serial != old {
		t.Fatal("the restarted blue does not hold the grant recorded")
	}
	if resp, _ := w.keyStatus(t, keyPort, k.Key, portRoute); resp.StatusCode != http.StatusOK {
		t.Fatalf("the key within the window: %d", resp.StatusCode)
	}
	w.sendEnvelope(newer)
	testutil.Eventually(t, within, "the newer grant in force again", func() bool { return w.blue.Status().Grant.Serial == old+1 })
	refused("a key the newer grant, sent again, ended")

	// Saving works again: the pass records the grant and the ending.
	fail.Store(false)
	testutil.Eventually(t, within, "the grant recorded", func() bool { return w.log.count(logGrantRecorded) == 1 })
	testutil.Eventually(t, within, "the alarm's cause cleared", func() bool { return !grantAlarmActive(w.blue.impl) })
	testutil.Eventually(t, within, "the keys saved", func() bool {
		p := w.blue.impl
		b, err := s.dir.Read(accessKeysFile, key.MaxState)
		p.kmu.Lock()
		defer p.kmu.Unlock()
		return err == nil && bytes.Equal(b, p.accessKeys.Encode())
	})
	w.stop()
	w.restart(t, s, c, keyPort, opts)
	if g := w.blue.impl.inForce(); g == nil || g.Serial != old+1 {
		t.Fatal("the restarted blue does not hold the grant recorded once saving worked")
	}
	refused("a key ended, after a restart")
	if ks, err := w.blue.Keys(w.socks.me, name); err != nil || len(ks) != 0 {
		t.Fatalf("keys after the restart: %v, %v", ks, err)
	}
}

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14): the record is always of the newest grant in force. Two
// newer grants unsaved, then saving works: the pass records the newest. A
// grant unsaved, then a newer one saved: the pass writes nothing over it.
// And while the grant file alone cannot be written, the other writes of the
// memory still record the grant the grant file holds, so a restart puts that
// one back in force rather than ignoring it.
func TestGrantUnsavedRecordsNewest(t *testing.T) {
	u := newUnit(t)
	var failAll, failGrant atomic.Bool
	orig := u.p.write
	u.p.write = func(name string, data []byte) error {
		if failAll.Load() || (failGrant.Load() && name == grantFile) {
			return errTestWrite
		}
		return orig(name, data)
	}
	stored := func(want int64, env []byte) {
		t.Helper()
		if got := recordedSerial(t, u.p); got != want {
			t.Fatalf("the memory file records serial %d; want %d", got, want)
		}
		b, err := u.dir.Read(grantFile, maxStoredGrant)
		if err != nil || !bytes.Equal(b, env) {
			t.Fatalf("the grant file does not hold serial %d: %v", want, err)
		}
		if g := u.open(u.clock).inForce(); g == nil || g.Serial != want {
			t.Fatalf("a restart does not put serial %d in force", want)
		}
	}
	accept := func(serial int64) []byte {
		t.Helper()
		env := u.grantEnv(serial, nil)
		if !u.p.applyGrant(env, nil) {
			t.Fatalf("serial %d refused: %+v", serial, u.p.status().LastRefusal)
		}
		return env
	}
	stored10 := accept(10)
	stored(10, stored10)

	failAll.Store(true)
	accept(11)
	env12 := accept(12)
	if g := u.p.inForce(); g == nil || g.Serial != 12 {
		t.Fatal("the newest unsaved grant is not in force")
	}
	if r := u.p.currentReport(); r.Grant == nil || r.Grant.Serial != 12 || r.LastRefusal != nil || r.Counts.GrantsRefused != 0 {
		t.Fatalf("reported %+v, refusal %+v", r.Grant, r.LastRefusal)
	}
	stored(10, stored10)
	failAll.Store(false)
	u.p.grantPass()
	stored(12, env12)
	if u.p.unsaved != nil {
		t.Fatal("still unsaved once recorded")
	}

	failAll.Store(true)
	accept(13)
	failAll.Store(false)
	env14 := accept(14)
	u.p.grantPass()
	stored(14, env14)
	if u.log.count(logGrantRecorded) != 1 {
		t.Fatalf("recorded logged %d times; want 1, for 12", u.log.count(logGrantRecorded))
	}

	failGrant.Store(true)
	env15 := accept(15)
	if err := u.p.flush(); err != nil {
		t.Fatal(err)
	}
	stored(14, env14)
	failGrant.Store(false)
	u.p.grantPass()
	stored(15, env15)
}

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14): while a grant in force is not recorded, a mapping and a
// request, which must be saved first, are still refused as not saved.
func TestGrantUnsavedMapAndRegisterRefused(t *testing.T) {
	var fail atomic.Bool
	w := startMaps(t, failingAll(&fail))
	fail.Store(true)
	w.sendWild(wildGrant(w.port, w.fixedPort, randA, randB))
	serial := w.serial
	testutil.Eventually(t, within, "the grant in force", func() bool { return w.blue.Status().Grant.Serial == serial })
	if raised(w.log, alarmGrant, grantUnsaved) != 1 {
		t.Fatalf("not alarmed: %q", w.log.all())
	}
	if err := w.blue.Map(ownerUID, mustName(t, randA), w.port); err != ErrMapNotSaved {
		t.Fatalf("map: %v", err)
	}

	var failR atomic.Bool
	r := startRequests(t, failingAll(&failR))
	r.listen(8080, ownerUID)
	failR.Store(true)
	r.sendGrant(static(linkHost, grant.ModeLink, 8080))
	serial = r.serial
	testutil.Eventually(t, within, "the grant in force", func() bool { return r.blue.Status().Grant.Serial == serial })
	if _, err := r.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink); err != ErrRequestNotSaved {
		t.Fatalf("register: %v", err)
	}
}
