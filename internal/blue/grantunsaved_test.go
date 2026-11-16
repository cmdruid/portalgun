package blue

import (
	"bytes"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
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

// memoryAlarmActive reports whether the cause of the "memory unsaved" alarm
// was present when blue last looked.
func memoryAlarmActive(p *portal) bool {
	p.amu.Lock()
	defer p.amu.Unlock()
	return p.alarmStates[alarmMemory].state.active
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
// no longer lists a link name's links, removes a name and adds one takes
// effect at once: the ended session's cookie no longer works and its
// WebSocket is closed, the removed name is no longer served, the added name
// is served, the report holds the new serial and no refusal, and "memory
// unsaved" is raised and delivered; the memory file still records the old
// grant. A grant with a lower serial than the unsaved one in force is
// refused. While the grant in force is not recorded, no link is confirmed
// (SPEC §6, "Proposed for phase N", V-6), with the one page for a link that
// cannot be used. Once saving works, the next pass records the grant, the
// log says so, the alarm's cause clears, and the link is confirmed.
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
	w.forgetLinks(linkHostB)
	next := entriesWith(w.entries, openHost, func(*grant.Entry) bool { return false })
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
	if raised(w.log, alarmMemory, memoryUnsaved) != 1 || w.log.count(logGrantUnsaved) != 1 {
		t.Fatalf("not alarmed or logged once: %q", w.log.all())
	}
	testutil.Eventually(t, within, "the alarm delivered", func() bool { return w.sink.count("portal-blue alarm: memory unsaved") == 1 })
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

	// Proves SPEC §6 ("Proposed for phase N", V-6): while the grant in force
	// is not recorded, no link is confirmed, so that a restart cannot bring
	// back a use it spent.
	rc := w.rawTo(t, linkHost)
	rc.write(request("POST", linkHost, link.Path, "t="+keep))
	if resp, body := rc.response("POST"); resp.StatusCode != http.StatusForbidden || body != wantUnusable || len(resp.Cookies()) != 0 {
		t.Fatalf("a confirmation under an unsaved grant: %d %q", resp.StatusCode, body)
	}
	if !logged(w.log, "request answered by blue", "status=403", "reason=unsaved") {
		t.Fatal("the reason, unsaved, is not logged")
	}

	// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the
	// owner on 2026-11-14): once saving works, the next pass records the
	// grant in force, says so, and the alarm's cause clears.
	fail.Store(false)
	testutil.Eventually(t, within, "the grant recorded", func() bool { return w.log.count(logRecorded) == 1 })
	if got := recordedSerial(t, p); got != w.serial {
		t.Fatalf("the memory file records serial %d; want %d", got, w.serial)
	}
	testutil.Eventually(t, within, "the alarm's cause cleared", func() bool { return !memoryAlarmActive(p) })
	w.showPage(t, linkHost, keep)
	if c := w.confirm(t, linkHost, keep); c == "" {
		t.Fatal("no session once the grant is recorded")
	}
}

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14): with nothing writable, a grant that no longer lists a key
// refuses it at the edge at once (the service sees nothing) and raises
// "memory unsaved". If blue restarts while saving still fails, it starts
// with what is on disk, the old grant and the old key, which works again:
// that is the window the rule accepts (SPEC §6, "Proposed for phase N",
// V-6: bounded by credentials_until), until red delivers the newer grant
// again, which ends the key again. Once saving works the next pass records
// the grant, and a restart then starts with the new grant, the key still
// ended.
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
	k := w.newKey(t, keyPort, 0, "")
	old := w.serial
	w.forgetKeys(keyPort)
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
	newer := grantFor(t, w.admin, w.keys.Portal, old+1, []grant.Entry{base}, nil)
	w.serial = old + 1
	w.sendEnvelope(newer)
	testutil.Eventually(t, within, "the grant in force", func() bool { return w.blue.Status().Grant.Serial == old+1 })
	refused("a key the unsaved grant ended")
	if raised(w.log, alarmMemory, memoryUnsaved) != 1 {
		t.Fatalf("not alarmed: %q", w.log.all())
	}

	// Blue stops while saving still fails: one more attempt, logged.
	w.stop()
	if w.log.count(logUnsavedFinal) != 1 {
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

	// Saving works again: the pass records the grant.
	fail.Store(false)
	testutil.Eventually(t, within, "the grant recorded", func() bool { return w.log.count(logRecorded) == 1 })
	testutil.Eventually(t, within, "the alarm's cause cleared", func() bool { return !memoryAlarmActive(w.blue.impl) })
	w.stop()
	w.restart(t, s, c, keyPort, opts)
	if g := w.blue.impl.inForce(); g == nil || g.Serial != old+1 {
		t.Fatal("the restarted blue does not hold the grant recorded once saving worked")
	}
	refused("a key ended, after a restart")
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
	u.p.recordPass()
	stored(12, env12)
	if u.p.unsaved != nil {
		t.Fatal("still unsaved once recorded")
	}

	failAll.Store(true)
	accept(13)
	failAll.Store(false)
	env14 := accept(14)
	u.p.recordPass()
	stored(14, env14)
	if u.log.count(logRecorded) != 1 {
		t.Fatalf("recorded logged %d times; want 1, for 12", u.log.count(logRecorded))
	}

	failGrant.Store(true)
	env15 := accept(15)
	if err := u.p.flush(); err != nil {
		t.Fatal(err)
	}
	stored(14, env14)
	failGrant.Store(false)
	u.p.recordPass()
	stored(15, env15)
}
