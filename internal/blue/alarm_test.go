package blue

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// alarmSink is a Config.Alarm that keeps the lines it is given. If hold is
// set, each call waits until release is closed or its context ends.
type alarmSink struct {
	hold    bool
	release chan struct{}

	mu    sync.Mutex
	lines []string
	busy  int
	most  int
}

func newSink(hold bool) *alarmSink { return &alarmSink{hold: hold, release: make(chan struct{})} }

func (s *alarmSink) alarm(ctx context.Context, line string) {
	s.mu.Lock()
	s.busy++
	s.most = max(s.most, s.busy)
	s.mu.Unlock()
	if s.hold {
		select {
		case <-s.release:
		case <-ctx.Done():
		}
	}
	s.mu.Lock()
	s.busy--
	s.lines = append(s.lines, line)
	s.mu.Unlock()
}

func (s *alarmSink) count(line string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.lines {
		if l == line {
			n++
		}
	}
	return n
}

func (s *alarmSink) mostAtOnce() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.most
}

// withAlarm gives blue the sink, looks at the alarm's conditions every few
// milliseconds and reports quickly.
func withAlarm(s *alarmSink) func(*Config) {
	return func(c *Config) {
		c.Alarm = s.alarm
		c.AlarmEvery = 5 * time.Millisecond
		c.ReportSoon = 20 * time.Millisecond
		c.ReportEvery = time.Hour
	}
}

// raised counts the alarms of kind, with detail, that blue has logged.
func raised(r *recorder, kind, detail string) int {
	want := "WARN alarm raised kind=" + kind + " detail=" + detail
	n := 0
	for _, l := range r.all() {
		if l == want {
			n++
		}
	}
	return n
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): a kind is raised when
// its cause appears, again every 24 hours while it lasts, and never twice
// within an hour; an event within the hour waits for the hour to pass.
func TestAlarmStateRules(t *testing.T) {
	type step struct {
		op      string // "on", "off" (a condition), "event", "poke"
		at      time.Duration
		raising bool
	}
	h := time.Hour
	for _, c := range []struct {
		name  string
		steps []step
	}{
		// Proves SPEC §9: a condition is raised when it appears, once.
		{"appears", []step{{"on", 0, true}, {"on", time.Minute, false}, {"on", 23 * h, false}}},
		// Proves SPEC §9: a condition is raised again each day it lasts.
		{"lasts a day", []step{{"on", 0, true}, {"on", 24*h - 1, false}, {"on", 24 * h, true}, {"on", 47 * h, false}, {"on", 48 * h, true}}},
		// Proves SPEC §9: a condition that goes and comes back within the
		// hour is not raised again until the hour has passed.
		{"comes back within the hour", []step{{"on", 0, true}, {"off", 10 * time.Minute, false}, {"on", 20 * time.Minute, false}, {"on", 59 * time.Minute, false}, {"on", h, true}, {"on", 2 * h, false}}},
		// Proves SPEC §9: a condition that goes before the hour is not raised
		// for its second appearance.
		{"gone before the hour", []step{{"on", 0, true}, {"off", 10 * time.Minute, false}, {"on", 20 * time.Minute, false}, {"off", 30 * time.Minute, false}, {"on", 90 * time.Minute, true}}},
		// Proves SPEC §9: a condition that comes back after the hour is
		// raised at once.
		{"comes back later", []step{{"on", 0, true}, {"off", h, false}, {"on", 2 * h, true}}},
		// Proves SPEC §9: an event is raised at once, a stream of them once
		// an hour.
		{"events", []step{{"event", 0, true}, {"event", time.Minute, false}, {"event", 30 * time.Minute, false}, {"poke", 59 * time.Minute, false}, {"poke", h, true}, {"poke", 2 * h, false}, {"poke", 30 * h, false}, {"event", 30 * h, true}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var s alarmState
			for i, st := range c.steps {
				var got bool
				switch st.op {
				case "on":
					s, got = s.observe(true, st.at)
				case "off":
					s, got = s.observe(false, st.at)
				case "event":
					s, got = s.event(st.at)
				case "poke":
					s, got = s.poke(st.at)
				}
				if got != st.raising {
					t.Fatalf("step %d (%s at %v): raised %v; want %v", i, st.op, st.at, got, st.raising)
				}
			}
		})
	}
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): the grant-overdue and
// certificate rules.
func TestAlarmConditionRules(t *testing.T) {
	const d = 24 * 3600
	for _, c := range []struct {
		name                 string
		signed, created, now int64
		want                 bool
		word                 string
	}{
		// Proves SPEC §6 ("Proposed for phase N", N-31): a grant signed two days ago is not yet overdue.
		{"grant two days", 1000, 1, 1000 + 2*d, false, overdueOld},
		// Proves SPEC §6 ("Proposed for phase N", N-31): a grant signed more than two days ago is overdue.
		{"grant older", 1000, 1, 1000 + 2*d + 1, true, overdueOld},
		// Proves SPEC §6 ("Proposed for phase N", N-31): with no grant, a state two days old is not.
		{"no grant two days", 0, 1000, 1000 + 2*d, false, overdueNone},
		// Proves SPEC §6 ("Proposed for phase N", N-31): with no grant, an older state is overdue.
		{"no grant older", 0, 1000, 1000 + 2*d + 1, true, overdueNone},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, word := grantOverdue(c.signed, c.created, c.now)
			if got != c.want || word != c.word {
				t.Fatalf("%v %q; want %v %q", got, word, c.want, c.word)
			}
		})
	}
	for _, c := range []struct {
		name         string
		notAfter     int64
		failures     int
		now          int64
		wantTroubled bool
	}{
		// Proves SPEC §9: a certificate with two days left is not in trouble.
		{"two days left", 1000 + 2*d, 0, 1000, false},
		// Proves SPEC §9: less than two days left is.
		{"less than two days", 1000 + 2*d - 1, 0, 1000, true},
		// Proves SPEC §9: two failures in a row are not.
		{"two failures", 0, 2, 1000, false},
		// Proves SPEC §9: three failures in a row are.
		{"three failures", 1000 + 9*d, 3, 1000, true},
		// Proves SPEC §9: no certificate yet, and no failures, is not.
		{"none yet", 0, 0, 1000, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := certificateTrouble(c.notAfter, c.failures, c.now); got != c.wantTroubled {
				t.Fatalf("%v; want %v", got, c.wantTroubled)
			}
		})
	}
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): with no grant, a state
// more than two days old raises grant-overdue, found by the periodic
// look, once; again after 24 hours; the line holds the kind and a fixed
// word, and the alarm count in the report rises.
func TestAlarmGrantOverdueNone(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink)})
	p := f.blue.impl
	p.checkAlarms()
	if n := raised(f.log, alarmGrantOverdue, overdueNone); n != 0 {
		t.Fatalf("raised %d times on a new state", n)
	}
	f.clock.Advance(2*day + time.Minute)
	testutil.Eventually(t, within, "the alarm program told", func() bool { return sink.count("portal-blue alarm: grant-overdue none") == 1 })
	p.checkAlarms()
	f.clock.Advance(23 * time.Hour)
	p.checkAlarms()
	if n := raised(f.log, alarmGrantOverdue, overdueNone); n != 1 {
		t.Fatalf("raised %d times within a day; want 1", n)
	}
	f.waitReport("a report counting the alarm", func(r *grant.Report) bool { return r.Counts.Alarms == 1 })
	f.clock.Advance(time.Hour)
	testutil.Eventually(t, within, "raised again after a day", func() bool { return sink.count("portal-blue alarm: grant-overdue none") == 2 })
	f.waitReport("a report counting both", func(r *grant.Report) bool { return r.Counts.Alarms == 2 })
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): a grant in force
// signed more than two days ago raises grant-overdue.
func TestAlarmGrantOverdueOld(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink)})
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitServing("app.example.test")
	f.clock.Advance(2 * day)
	f.blue.impl.checkAlarms()
	if n := raised(f.log, alarmGrantOverdue, overdueOld); n != 0 {
		t.Fatalf("raised at two days")
	}
	f.clock.Advance(time.Minute)
	testutil.Eventually(t, within, "grant-overdue raised", func() bool { return sink.count("portal-blue alarm: grant-overdue old") == 1 })
	if raised(f.log, alarmGrantOverdue, overdueNone) != 0 {
		t.Fatal("raised for no grant while one is in force")
	}
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): a stream of refused
// grants raises the alarm once within the hour while the refusal count
// still rises; the refusals that went on are raised once the hour passes.
func TestAlarmRefusedStream(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink)})
	for range 10 {
		f.sendRefused()
	}
	testutil.Eventually(t, within, "ten refusals", func() bool { return f.blue.Status().Refused == 10 })
	testutil.Eventually(t, within, "the alarm program told", func() bool { return sink.count("portal-blue alarm: refused grant") == 1 })
	if n := raised(f.log, alarmRefused, "grant"); n != 1 {
		t.Fatalf("raised %d times; want 1", n)
	}
	f.waitReport("a report with ten refusals and one alarm", func(r *grant.Report) bool {
		return r.Counts.GrantsRefused == 10 && r.Counts.Alarms == 1
	})
	f.clock.Advance(59 * time.Minute)
	f.blue.impl.checkAlarms()
	if n := raised(f.log, alarmRefused, "grant"); n != 1 {
		t.Fatalf("raised %d times within the hour; want 1", n)
	}
	f.clock.Advance(time.Minute)
	testutil.Eventually(t, within, "raised for the later refusals", func() bool { return raised(f.log, alarmRefused, "grant") == 2 })
	f.sendRefused()
	testutil.Eventually(t, within, "eleven refusals", func() bool { return f.blue.Status().Refused == 11 })
	f.blue.impl.checkAlarms()
	if n := raised(f.log, alarmRefused, "grant"); n != 2 {
		t.Fatalf("raised %d times; want 2", n)
	}
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): a wall clock behind
// the time floor raises clock-behind, once, and again after a day.
func TestAlarmClockBehind(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink)})
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitServing("app.example.test")
	p := f.blue.impl
	p.checkAlarms()
	if raised(f.log, alarmClockBehind, "") != 0 {
		t.Fatal("raised with the clock right")
	}
	f.clock.SetWall(f.clock.Now().Add(-time.Hour))
	testutil.Eventually(t, within, "clock-behind raised", func() bool { return sink.count("portal-blue alarm: clock-behind") == 1 })
	p.checkAlarms()
	f.clock.Advance(23 * time.Hour)
	p.checkAlarms()
	if n := raised(f.log, alarmClockBehind, ""); n != 1 {
		t.Fatalf("raised %d times within a day", n)
	}
	f.clock.Advance(time.Hour)
	testutil.Eventually(t, within, "raised again after a day", func() bool { return sink.count("portal-blue alarm: clock-behind") == 2 })
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): a served name whose
// certificate has less than two days left raises certificate, with the
// name, once.
func TestAlarmCertificateExpiring(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink), fake: func(fc *fakeCerts) { fc.life = 36 * time.Hour }})
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080), static("b.example.test", grant.AccessOpen, 8081))
	testutil.Eventually(t, within, "certificate raised for each name", func() bool {
		return sink.count("portal-blue alarm: certificate app.example.test") == 1 && sink.count("portal-blue alarm: certificate b.example.test") == 1
	})
	f.blue.impl.checkAlarms()
	if n := raised(f.log, alarmCertificate, "app.example.test"); n != 1 {
		t.Fatalf("raised %d times; want 1", n)
	}
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): three attempts in a
// row that fail raise certificate; two do not.
func TestAlarmCertificateFailing(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink), fake: func(fc *fakeCerts) { fc.failing = true }})
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	testutil.Eventually(t, within, "one failure", func() bool { return f.fake.attempts(nameSub(t, "app.example.test")).failures == 1 })
	f.fake.failAgain()
	f.blue.impl.checkAlarms()
	if raised(f.log, alarmCertificate, "app.example.test") != 0 {
		t.Fatal("raised after two failures")
	}
	f.fake.failAgain()
	testutil.Eventually(t, within, "certificate raised", func() bool { return sink.count("portal-blue alarm: certificate app.example.test") == 1 })
}

// Proves SPEC §4: the count of alarms is kept in the memory file and
// survives a restart, and the report carries it.
func TestAlarmCountSurvivesRestart(t *testing.T) {
	u := newUnit(t)
	now := u.clock.Now().Unix()
	if u.p.applyGrant(u.grantEnv(5, func(g *grant.Grant) { g.Signed, g.Expires = now-lifetime-10, now-10 }), nil) {
		t.Fatal("an expired grant was accepted")
	}
	if got := u.p.status().Alarms; got != 1 {
		t.Fatalf("alarms %d; want 1", got)
	}
	p := u.open(testutil.NewClock(u.clock.Now().Add(time.Hour)))
	if got := p.status().Alarms; got != 1 {
		t.Fatalf("alarms after a restart %d; want 1", got)
	}
	if got := p.currentReport().Counts.Alarms; got != 1 {
		t.Fatalf("report after a restart counts %d alarms; want 1", got)
	}
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): when more alarms wait
// for the alarm program than the queue holds, each is still logged and
// counted.
func TestAlarmQueueFull(t *testing.T) {
	u := newUnit(t)
	sink := newSink(false)
	cfg := u.config(u.clock)
	cfg.Alarm = sink.alarm
	p, err := newPortal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing runs the alarm program: Run has not been called.
	const n = certificateRoom + 2
	for range n {
		p.raise(alarmCertificate, "app.example.test")
	}
	if got := p.status().Alarms; got != n {
		t.Fatalf("alarms %d; want %d", got, n)
	}
	if got := u.log.count("alarm not passed to the alarm program"); got != 2 {
		t.Fatalf("%d alarms logged as not passed on; want 2", got)
	}
	if got := raised(u.log, alarmCertificate, "app.example.test"); got != n {
		t.Fatalf("%d alarms logged; want %d", got, n)
	}
}

// Proves SPEC §9 (proposed, "The notify command and blue's alarm
// command"): an alarm program that does not return holds up neither the
// acceptance of grants nor reports, and is never run twice at once.
func TestSlowAlarm(t *testing.T) {
	sink := newSink(true)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink)})
	f.sendRefused()
	f.clock.Advance(8*day + time.Minute) // grant-overdue, with no grant
	testutil.Eventually(t, within, "two alarms raised", func() bool { return f.blue.Status().Alarms == 2 })

	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitServing("app.example.test")
	f.waitReport("a report with the grant", func(r *grant.Report) bool { return r.Grant != nil && r.Grant.Serial == f.serial })

	close(sink.release)
	testutil.Eventually(t, within, "both lines given", func() bool {
		return sink.count("portal-blue alarm: refused grant") == 1 && sink.count("portal-blue alarm: grant-overdue none") == 1
	})
	if n := sink.mostAtOnce(); n != 1 {
		t.Fatalf("the alarm program ran %d at once", n)
	}
}

// Proves SPEC §9 (proposed, "Blue's alarm, exactly"): an alarm's line holds
// only the kind and a fixed word or a name from the grant, all printable
// ASCII.
func TestAlarmLines(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink), fake: func(fc *fakeCerts) { fc.life = time.Hour }})
	f.sendRefused()
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	testutil.Eventually(t, within, "two lines", func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		return len(sink.lines) >= 2
	})
	sink.mu.Lock()
	lines := slices.Clone(sink.lines)
	sink.mu.Unlock()
	allowed := []string{
		"portal-blue alarm: refused grant",
		"portal-blue alarm: certificate app.example.test",
	}
	for _, l := range lines {
		if !slices.Contains(allowed, l) || strings.ContainsFunc(l, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
			t.Fatalf("line %q", l)
		}
	}
}
