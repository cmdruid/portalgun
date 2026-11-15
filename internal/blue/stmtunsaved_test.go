package blue

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// recordedStatement is the serial number of the statement the memory file
// in p's state directory records.
func recordedStatement(t *testing.T, p *portal) int64 {
	t.Helper()
	m, err := readMemory(p.cfg.State)
	if err != nil {
		t.Fatal(err)
	}
	return m.Statement.Serial
}

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14): with nothing in the state directory writable, the shape of
// the full-disk finding: the admin pushes (a new statement, and a grant that
// raises a key name's generation, ending its keys), and red reconnects. The
// handshake with the newer statement succeeds, nothing is refused, "memory
// unsaved" is raised, and the grant that follows takes effect: the ended
// key is refused at the edge. A reconnection that presents a statement with
// a lower serial than the unsaved one held is refused. Blue restarted while
// saving still fails starts from the statement on disk (the old one) and
// accepts the newer one again in the handshake. Once saving works, the next
// pass records the statement and the grant, and the alarm's cause clears.
func TestStatementUnsavedHandshake(t *testing.T) {
	var fail atomic.Bool
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	opts := func(o *fixtureOpts) {
		failingAll(&fail)(o)
		also(reconnectFast(10*time.Millisecond, 20*time.Millisecond))(o)
		also(func(c *Config) { c.LinksEvery = 10 * time.Millisecond })(o)
	}
	w.startOn(s, c, opts)
	base := keyedEntry(keyPort, grant.ModeKey, w.port, "", grant.Account{Name: "svc", UID: ownerUID}, portRoute)
	w.sendAccepted(t, []grant.Entry{base}, nil)
	k := w.newKey(t, keyPort, 0, "")
	p := w.blue.impl
	held := w.blue.Status().Statement.Serial
	refusedBefore := w.blue.Status().Refused

	fail.Store(true)
	newer := stmtEnv(t, w.admin, w.redID.Public(), c, held+1, nil)
	w.stmt.Store(&newer)
	w.endTunnel()
	w.nextTunnel()
	if st := w.blue.Status(); st.Statement.Serial != held+1 || st.Refused != refusedBefore || st.LastRefusal != nil {
		t.Fatalf("after the handshake: statement %+v, refused %d, %+v", st.Statement, st.Refused, st.LastRefusal)
	}
	if raised(w.log, alarmMemory, memoryUnsaved) != 1 || w.log.count(logStatementUnsaved) != 1 {
		t.Fatalf("not alarmed or logged once: %q", w.log.all())
	}
	if got := recordedStatement(t, p); got != held {
		t.Fatalf("the memory file records statement %d; want the old %d", got, held)
	}
	raisedGen := base
	raisedGen.KeyGeneration = 2
	w.sendAccepted(t, []grant.Entry{raisedGen}, nil)
	pushed := w.serial
	before := w.portSvc.count()
	resp, body := w.keyStatus(t, keyPort, k.Key, portRoute)
	wantKeyRefusal(t, "a key the grant after the handshake ended", resp, body)
	if w.portSvc.count() != before {
		t.Fatal("the ended key reached the service")
	}

	// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the
	// owner on 2026-11-14): the serial floor in memory is the unsaved
	// statement's: red presenting the one recorded on disk is refused.
	older := stmtEnv(t, w.admin, w.redID.Public(), c, held, nil)
	w.stmt.Store(&older)
	w.endTunnel()
	testutil.Eventually(t, within, "the older statement refused", func() bool {
		r := w.blue.Status().LastRefusal
		return r != nil && r.What == whatStatement && r.Serial == held && r.Reason == grant.ErrSerialLower.Error()
	})
	w.stmt.Store(&newer)
	w.nextTunnel()

	// Blue stops while saving fails, and starts again from what is on disk:
	// the old statement (and the old grant) until red presents the newer.
	w.stop()
	if w.log.count(logUnsavedFinal) != 1 {
		t.Fatalf("the final attempt not logged: %q", w.log.all())
	}
	if got := recordedStatement(t, p); got != held {
		t.Fatalf("on disk at the stop: statement %d; want %d", got, held)
	}
	s.stmt = newer
	w.restart(t, s, c, keyPort, opts)
	if st := w.blue.Status(); st.Statement.Serial != held+1 {
		t.Fatalf("the restarted blue holds statement %d; want the newer %d accepted again", st.Statement.Serial, held+1)
	}
	if raised(w.log, alarmMemory, memoryUnsaved) != 1 {
		t.Fatalf("the restarted blue did not alarm: %q", w.log.all())
	}
	w.sendEnvelope(grantFor(t, w.admin, w.keys.Portal, pushed, []grant.Entry{raisedGen}, nil))
	testutil.Eventually(t, within, "the grant in force again", func() bool { return w.blue.Status().Grant.Serial == pushed })

	// Saving works again: both are recorded.
	fail.Store(false)
	p = w.blue.impl
	testutil.Eventually(t, within, "both recorded", func() bool { return w.log.count(logRecorded) == 1 })
	if got := recordedStatement(t, p); got != held+1 {
		t.Fatalf("the memory file records statement %d; want %d", got, held+1)
	}
	if got := recordedSerial(t, p); got != pushed {
		t.Fatalf("the memory file records grant %d; want %d", got, pushed)
	}
	b, err := s.dir.Read(statementFile, maxStoredStatement)
	if err != nil || !bytes.Equal(b, newer) {
		t.Fatalf("the statement file does not hold the newer statement: %v", err)
	}
	testutil.Eventually(t, within, "the alarm's cause cleared", func() bool { return !memoryAlarmActive(p) })
}
