package blue

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// sameRed is an admin, a red and a state directory that outlive one run of
// blue, so that a test can stop blue and start it again as a machine
// restarts it: the same admin key, the same red with the same statement.
type sameRed struct {
	t     *testing.T
	dir   *state.Dir
	admin signed.Signer
	red   *tunnel.Identity
	keys  Keys
	stmt  []byte
}

func newSameRed(t *testing.T) *sameRed {
	t.Helper()
	s := &sameRed{t: t, dir: newState(t), admin: newAdmin(t), red: newRedID(t)}
	keys, err := initWithAccount(s.dir)
	if err == nil {
		// As setup leaves it: an empty links file.
		err = initLinks(s.dir)
	}
	if err != nil {
		t.Fatal(err)
	}
	s.keys = keys
	s.stmt = statementEnv(t, s.admin, testTunnel, s.red.Public())
	return s
}

// start runs blue on the state with clock c; more changes the options.
func (s *sameRed) start(c *testutil.Clock, more func(*fixtureOpts)) *fixture {
	s.t.Helper()
	o := fixtureOpts{
		state: s.dir, admin: s.admin, redID: s.red, clock: c,
		statement: func(*fixture) []byte { return s.stmt },
	}
	if more != nil {
		more(&o)
	}
	return startFixture(s.t, o)
}

// grantAt is a grant for app.example.test signed at signedAt.
func (s *sameRed) grantAt(serial int64, signedAt time.Time) []byte {
	s.t.Helper()
	return grantFor(s.t, s.admin, s.keys.Portal, serial, []grant.Entry{static("app.example.test", grant.AccessOpen, 8080)}, func(g *grant.Grant) {
		g.Signed, g.Expires = signedAt.Unix(), signedAt.Unix()+lifetime
	})
}

// countWrites counts every write blue makes to its state directory.
func countWrites(n *atomic.Int64) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				n.Add(1)
				return orig(name, data)
			}
		}
	}
}

// errTestWrite is what a test's failing write returns.
var errTestWrite = errors.New("test: the disk is full")

// Proves SPEC §4: the time floor is written on its own every FloorEvery while blue runs, and a write that fails is logged and tried again at the next tick.
func TestFloorWrittenWhileRunning(t *testing.T) {
	var failing atomic.Bool
	s := newSameRed(t)
	f := s.start(testutil.NewClock(time.Now()), func(o *fixtureOpts) {
		o.config = func(c *Config) { c.FloorEvery = 5 * time.Millisecond }
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if failing.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	})
	f.clock.Advance(time.Hour)
	want := f.blue.Status().Floor
	testutil.Eventually(t, within, "the floor on disk", func() bool {
		m, err := readMemory(s.dir)
		return err == nil && m.Floor >= want
	})
	failing.Store(true)
	testutil.Eventually(t, within, "two failed writes logged", func() bool { return f.log.count("time floor not recorded") >= 2 })
	f.clock.Advance(time.Hour)
	want = f.blue.Status().Floor
	failing.Store(false)
	testutil.Eventually(t, within, "the floor on disk again", func() bool {
		m, err := readMemory(s.dir)
		return err == nil && m.Floor >= want
	})
}

// Blue runs a week at a time and is restarted with its wall clock set back
// to an hour after the grant was signed, and red sends the same old grant
// each time: after 30 days of running in all the grant is no longer in
// force.
//
// Proves SPEC §4: blue's time floor survives a restart with the time it had measured.
func TestFloorSurvivesRestarts(t *testing.T) {
	s := newSameRed(t)
	signedAt := time.Now()
	g := s.grantAt(10, signedAt)
	var stopped int64
	for cycle := 1; cycle <= 5; cycle++ {
		wall := signedAt
		if cycle > 1 {
			wall = signedAt.Add(time.Hour)
		}
		f := s.start(testutil.NewClock(wall), nil)
		if got := f.blue.Status().Floor; got < stopped {
			t.Fatalf("cycle %d starts with the floor at %d; it was %d when blue stopped", cycle, got, stopped)
		}
		f.sendEnvelope(g)
		testutil.Eventually(t, within, "the grant in force", func() bool { return f.blue.Overview().Grant != nil })
		f.clock.Advance(7 * day)
		want := f.blue.Status().Floor
		f.stop()
		m, err := readMemory(s.dir)
		if err != nil {
			t.Fatal(err)
		}
		if m.Floor < want {
			t.Fatalf("cycle %d: the floor on disk after a stop is %d; blue had measured %d", cycle, m.Floor, want)
		}
		stopped = m.Floor
		if cycle == 5 {
			if o := f.blue.Overview(); o.Grant != nil {
				t.Fatalf("after %d days of running the grant signed then is still in force", 35)
			}
			if stopped < signedAt.Unix()+lifetime {
				t.Fatalf("after 35 days of running the floor is %d days past the signing", (stopped-signedAt.Unix())/86400)
			}
		}
	}
}

// Proves SPEC §4: every write of blue's memory carries the time floor's value at that moment, whoever makes it.
func TestEveryWriteCarriesTheFloor(t *testing.T) {
	u := newUnit(t)
	if !u.p.applyGrant(u.grantEnv(1, nil), nil) {
		t.Fatal("grant refused")
	}
	for _, c := range []struct {
		name  string
		write func()
	}{
		// Proves SPEC §4: an alarm's count is written with the floor's present value.
		{"alarm", func() { u.p.raise(alarmRefused, "grant") }},
		// Proves SPEC §4: a displacement's count is written with the floor's present value.
		{"displacement", func() { u.p.countDisplacement() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			u.clock.Advance(3 * day)
			want := u.p.status().Floor
			c.write()
			m, err := readMemory(u.dir)
			if err != nil {
				t.Fatal(err)
			}
			if m.Floor != want {
				t.Fatalf("floor on disk %d; blue's floor %d", m.Floor, want)
			}
		})
	}
}

// Proves SPEC §4: a chain of objects each signed two minutes ahead of the last cannot walk blue's time forward: it stays where the wall clock is, and the first object signed more than two minutes past blue's time is refused as signed in the future.
func TestSignedAheadCannotWalkTheFloor(t *testing.T) {
	u := newUnit(t)
	w := u.clock.Now().Unix()
	for i := int64(1); i <= 1000; i++ {
		at := w + grant.FutureSkew*i
		env := u.grantEnv(at, func(g *grant.Grant) { g.Signed, g.Expires = at, at+lifetime })
		ok := u.p.applyGrant(env, nil)
		switch {
		case i == 1 && !ok:
			t.Fatalf("a grant signed two minutes ahead was refused: %+v", u.p.status().LastRefusal)
		case i == 2:
			if ok {
				t.Fatalf("a grant signed four minutes ahead of the wall clock was accepted; blue's time is %d, the wall clock %d", u.p.blueNow(), w)
			}
			if r := u.p.status().LastRefusal; r == nil || r.Reason != grant.ErrFuture.Error() {
				t.Fatalf("refusal %+v; want signed in the future", r)
			}
		}
	}
	if got := u.p.blueNow(); got != w {
		t.Fatalf("after 1000 grants each signed two minutes ahead of the last, blue's time is %d seconds past the wall clock", got-w)
	}
}

// Proves SPEC §7: blue's state holds the grant it last accepted, and a restarted blue serves its names from it, and reports it, although red sends no grant.
func TestGrantKeptAcrossRestart(t *testing.T) {
	s := newSameRed(t)
	f := s.start(testutil.NewClock(time.Now()), nil)
	f.sendEnvelope(s.grantAt(10, time.Now()))
	f.waitServing("app.example.test")
	f.stop()

	f = s.start(testutil.NewClock(time.Now()), func(o *fixtureOpts) { o.config = fastReports(10*time.Millisecond, time.Hour) })
	f.waitServing("app.example.test")
	if o := f.blue.Overview(); o.Grant == nil || o.Grant.Serial != 10 {
		t.Fatalf("overview %+v", o)
	}
	f.waitReport("a report holding the grant", func(r *grant.Report) bool { return r.Grant != nil && r.Grant.Serial == 10 })
	if _, err := f.dialTLS(ctxWithin(t), "app.example.test"); err != nil {
		t.Fatalf("handshake for the restored grant's name: %v", err)
	}
}

// Proves SPEC §4: a stored grant that is not the one blue's memory records, or is not for blue's key, is ignored at start: nothing is in force and the report holds no grant.
func TestStoredGrantChecked(t *testing.T) {
	cases := []struct {
		name  string
		spoil func(u *unit, env []byte) []byte
	}{
		// Proves SPEC §4: a stored grant whose bytes were altered on disk is ignored.
		{"altered", func(u *unit, env []byte) []byte {
			b := append([]byte{}, env...)
			i := strings.Index(string(b), "app.example.test")
			if i < 0 {
				i = len(b) / 2
			}
			b[i+1] ^= 1
			return b
		}},
		// Proves SPEC §4: a stored grant that does not open under the admin key is ignored.
		{"other admin", func(u *unit, env []byte) []byte {
			return grantFor(u.t, newAdmin(u.t), u.keys.Portal, 10, nil, nil)
		}},
		// Proves SPEC §4: a stored grant for another machine's key is ignored, even with the hash the memory records.
		{"other key", func(u *unit, env []byte) []byte {
			other := grantFor(u.t, u.admin, newRedID(u.t).Public(), 10, nil, nil)
			m, err := readMemory(u.dir)
			if err != nil {
				u.t.Fatal(err)
			}
			m.Grant.Hash = grant.Hash(payloadOf(u.t, signed.Grant, other, u.admin))
			b, err := m.encode()
			if err != nil {
				u.t.Fatal(err)
			}
			if err := u.dir.Write(memoryFile, b); err != nil {
				u.t.Fatal(err)
			}
			return other
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := newUnit(t)
			env := u.grantEnv(10, nil)
			if !u.p.applyGrant(env, nil) {
				t.Fatal("grant refused")
			}
			stored, err := u.dir.Read("grant.envelope", 1<<20)
			if err != nil {
				t.Fatalf("the accepted grant is not in the state directory: %v", err)
			}
			if err := u.dir.Write("grant.envelope", c.spoil(u, stored)); err != nil {
				t.Fatal(err)
			}
			p := u.open(u.clock)
			if p.inForce() != nil {
				t.Fatal("a spoiled stored grant is in force")
			}
			if r := p.currentReport(); r.Grant != nil {
				t.Fatalf("the report holds grant %+v", *r.Grant)
			}
			if p.status().Grant.Serial != 10 || p.status().Refused != 0 {
				t.Fatalf("status %+v; want serial 10 remembered and nothing refused", p.status())
			}
			if n := u.log.count("stored grant ignored"); n != 1 {
				t.Fatalf("logged %d times", n)
			}
			// The serial number held still orders what comes next.
			if p.applyGrant(u.grantEnv(9, nil), nil) {
				t.Fatal("a lower serial number was accepted after the stored grant was ignored")
			}
		})
	}
}

// Proves SPEC §4: a stored grant that has expired by blue's time is not put in force at start, the report holds none, and the grant-overdue alarm is raised for the old grant.
func TestStoredGrantExpired(t *testing.T) {
	u := newUnit(t)
	if !u.p.applyGrant(u.grantEnv(10, nil), nil) {
		t.Fatal("grant refused")
	}
	later := testutil.NewClock(u.clock.Now().Add(31 * day))
	p := u.open(later)
	if p.inForce() != nil {
		t.Fatal("an expired grant is in force")
	}
	if r := p.currentReport(); r.Grant != nil {
		t.Fatalf("the report holds grant %+v", *r.Grant)
	}
	p.checkAlarms()
	if n := raised(u.log, alarmGrantOverdue, overdueOld); n != 1 {
		t.Fatalf("grant-overdue old raised %d times", n)
	}
}

// Proves SPEC §9 "Blue's alarm, exactly": a machine restarted with its grant fresh raises no grant-overdue alarm, however old its state.
func TestRestartRaisesNoOverdue(t *testing.T) {
	s := newSameRed(t)
	old := memory{StateCreated: time.Now().Unix() - 9*86400}
	b, err := old.encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.dir.Write(memoryFile, b); err != nil {
		t.Fatal(err)
	}
	f := s.start(testutil.NewClock(time.Now()), nil)
	g := s.grantAt(10, time.Now())
	f.sendEnvelope(g)
	f.waitServing("app.example.test")
	f.stop()
	// The first run may have raised grant-overdue before its first grant
	// arrived: the state was old and no grant had ever been accepted.
	before := f.blue.Status().Alarms

	f = s.start(testutil.NewClock(time.Now()), nil)
	f.blue.impl.checkAlarms()
	f.sendEnvelope(g)
	f.waitServing("app.example.test")
	f.blue.impl.checkAlarms()
	for _, w := range []string{overdueNone, overdueOld} {
		if n := raised(f.log, alarmGrantOverdue, w); n != 0 {
			t.Fatalf("grant-overdue %s raised %d times at a restart", w, n)
		}
	}
	if a := f.blue.Status().Alarms; a != before {
		t.Fatalf("%d alarms after the restart; %d before it", a, before)
	}
}

// Proves SPEC §9 "Blue's alarm, exactly": with a grant once accepted and now expired, grant-overdue is judged by that grant's signing time.
func TestOverdueAfterExpiry(t *testing.T) {
	u := newUnit(t)
	if !u.p.applyGrant(u.grantEnv(10, nil), nil) {
		t.Fatal("grant refused")
	}
	u.clock.Advance(31 * day)
	u.p.checkAlarms()
	if n := raised(u.log, alarmGrantOverdue, overdueOld); n != 1 {
		t.Fatalf("grant-overdue old raised %d times; none %d", n, raised(u.log, alarmGrantOverdue, overdueNone))
	}
}

// Proves SPEC §4: the same grant again, while it is in force, costs no write and no log line, however often red sends it.
func TestSameGrantFloodCostsNothing(t *testing.T) {
	var writes atomic.Int64
	s := newSameRed(t)
	f := s.start(testutil.NewClock(time.Now()), countWrites(&writes))
	g := s.grantAt(10, time.Now())
	f.sendEnvelope(g)
	f.waitServing("app.example.test")
	before, lines := writes.Load(), len(f.log.all())
	const n = 3000
	for range n {
		f.sendEnvelope(g)
	}
	// A different grant after them shows that all were judged.
	f.sendEnvelope(s.grantAt(11, time.Now()))
	testutil.Eventually(t, within, "the last grant accepted", func() bool { return f.blue.Status().Grant.Serial == 11 })
	if w := writes.Load() - before; w > 3 {
		t.Fatalf("%d writes for %d deliveries of the grant in force", w, n)
	}
	if l := len(f.log.all()) - lines; l > 10 {
		t.Fatalf("%d log lines for %d deliveries of the grant in force", l, n)
	}
	// The grant is put in force a moment before its acceptance is logged,
	// so the second line is waited for; a third would be seen with it, since
	// every delivery before the last grant was judged before it.
	testutil.Eventually(t, within, "the last grant's acceptance logged", func() bool { return f.log.count("grant accepted") >= 2 })
	if c := f.log.count("grant accepted"); c != 2 {
		t.Fatalf("%d grants logged as accepted; want 2", c)
	}
}

// Proves SPEC §4: the same statement again, while blue holds it, costs no write and no log line, however often red sends it.
func TestSameStatementFloodCostsNothing(t *testing.T) {
	var writes atomic.Int64
	s := newSameRed(t)
	f := s.start(testutil.NewClock(time.Now()), countWrites(&writes))
	testutil.Eventually(t, within, "the statement accepted", func() bool { return f.blue.Status().Statement.Serial == 1 })
	before, lines := writes.Load(), len(f.log.all())
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	const n = 3000
	for range n {
		if err := f.red.Send(ctx, tunnel.Message{Type: tunnel.TypeStatement, Envelope: s.stmt}); err != nil {
			t.Fatal(err)
		}
	}
	f.sendEnvelope(s.grantAt(10, time.Now()))
	testutil.Eventually(t, within, "the grant after them accepted", func() bool { return f.blue.Status().Grant.Serial == 10 })
	if w := writes.Load() - before; w > 3 {
		t.Fatalf("%d writes for %d deliveries of the statement held", w, n)
	}
	if l := len(f.log.all()) - lines; l > 10 {
		t.Fatalf("%d log lines for %d deliveries of the statement held", l, n)
	}
	if c := f.log.count("statement accepted"); c != 1 {
		t.Fatalf("%d statements logged as accepted; want 1", c)
	}
}

// Proves SPEC §4: a stream of refused grants is counted exactly, in the report and on disk after a clean stop, while the memory file and the log are written only a few times.
func TestRefusalFloodCostsLittle(t *testing.T) {
	var writes atomic.Int64
	s := newSameRed(t)
	f := s.start(testutil.NewClock(time.Now()), func(o *fixtureOpts) {
		countWrites(&writes)(o)
		o.config = fastReports(10*time.Millisecond, time.Hour)
	})
	f.sendEnvelope(s.grantAt(10, time.Now()))
	f.waitServing("app.example.test")
	before := writes.Load()
	low := s.grantAt(5, time.Now())
	const n = 5000
	for range n {
		f.sendEnvelope(low)
	}
	testutil.Eventually(t, 3*within, "all refused", func() bool { return f.blue.Status().Refused == n })
	if w := writes.Load() - before; w > 5 {
		t.Fatalf("%d writes for %d refusals", w, n)
	}
	if l := f.log.count("grant refused"); l > 2 {
		t.Fatalf("%d refusals logged", l)
	}
	f.waitReport("a report with every refusal", func(r *grant.Report) bool { return r.Counts.GrantsRefused == n })
	f.stop()
	m, err := readMemory(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.Refused != n {
		t.Fatalf("after a clean stop %d refusals on disk; want %d", m.Refused, n)
	}
}

// Proves SPEC §9 "Blue's alarm, exactly": a crowd of certificate alarms cannot push a refused, clock-behind, grant-overdue or displaced alarm out of the alarm program's queue.
func TestAlarmKindsHaveRoom(t *testing.T) {
	u := newUnit(t)
	sink := newSink(false)
	cfg := u.config(u.clock)
	cfg.Alarm = sink.alarm
	p, err := newPortal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing runs the alarm program yet: every alarm waits.
	for i := range 20 {
		p.alarmCondition(alarmCertificate, "n"+string(rune('a'+i))+".example.test", true, p.clock.Elapsed())
	}
	p.raise(alarmRefused, "grant")
	p.raise(alarmClockBehind, "")
	p.raise(alarmGrantOverdue, overdueOld)
	p.raise(alarmDisplaced, "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.deliverAlarms(ctx); close(done) }()
	for _, want := range []string{"refused grant", "clock-behind", "grant-overdue old", "displaced"} {
		testutil.Eventually(t, within, "the "+want+" alarm delivered", func() bool { return sink.count(alarmPrefix+want) == 1 })
	}
	cancel()
	<-done
	sink.mu.Lock()
	defer sink.mu.Unlock()
	certs, told := 0, false
	for _, l := range sink.lines {
		if strings.HasPrefix(l, alarmPrefix+alarmCertificate) {
			certs++
			told = told || strings.Contains(l, "20 names in trouble")
		}
	}
	if certs == 0 || certs > 4 {
		t.Fatalf("%d certificate alarms delivered; want 1 to 4", certs)
	}
	if !told {
		t.Fatalf("no certificate alarm says how many names are in trouble: %q", sink.lines)
	}
}
