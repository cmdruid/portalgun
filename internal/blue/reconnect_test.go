package blue

import (
	"math/rand/v2"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

func TestReconnectRule(t *testing.T) {
	rt := reconnectTimes{min: time.Second, max: time.Minute, reset: time.Minute, run: 3, calm: 10 * time.Minute}
	s := time.Second
	cases := []struct {
		name  string
		in    retryState
		end   attemptEnd
		wait  time.Duration
		out   retryState
		alarm bool
	}{
		// Proves SPEC §5: the first delay before reconnecting is one second.
		{"first failure", retryState{}, attemptEnd{}, s, retryState{delay: 2 * s}, false},
		// Proves SPEC §5: the delay doubles after each attempt.
		{"second failure", retryState{delay: 2 * s}, attemptEnd{}, 2 * s, retryState{delay: 4 * s}, false},
		// Proves SPEC §5: the delay doubles to no more than sixty seconds.
		{"near the cap", retryState{delay: 40 * s}, attemptEnd{}, 40 * s, retryState{delay: 60 * s}, false},
		// Proves SPEC §5: the delay stays at sixty seconds.
		{"at the cap", retryState{delay: 60 * s}, attemptEnd{}, 60 * s, retryState{delay: 60 * s}, false},
		// Proves SPEC §5: a tunnel that stayed up a minute puts the delay back to one second.
		{"tunnel lasted a minute", retryState{delay: 32 * s}, attemptEnd{lasted: time.Minute}, s, retryState{delay: 2 * s}, false},
		// Proves SPEC §5: a tunnel that ended within a minute does not put the delay back.
		{"tunnel lasted less", retryState{delay: 32 * s}, attemptEnd{lasted: 59 * s}, 32 * s, retryState{delay: 60 * s}, false},
		// Proves SPEC §5: a displaced machine waits the longest delay, whatever the delay was.
		{"displaced", retryState{delay: 2 * s}, attemptEnd{displaced: true}, 60 * s, retryState{delay: 4 * s, displaced: 1}, false},
		// Proves SPEC §5: a displaced machine waits the longest delay even after a tunnel that lasted.
		{"displaced after a minute", retryState{delay: 32 * s}, attemptEnd{lasted: time.Minute, displaced: true}, 60 * s, retryState{delay: 2 * s, displaced: 1}, false},
		// Proves SPEC §5: two displacements in a row do not raise the alarm.
		{"second displacement", retryState{delay: 4 * s, displaced: 1}, attemptEnd{displaced: true}, 60 * s, retryState{delay: 8 * s, displaced: 2}, false},
		// Proves SPEC §5: three displacements with no tunnel lasting ten minutes between them raise the alarm.
		{"third displacement in a row", retryState{delay: 8 * s, displaced: 2}, attemptEnd{lasted: 9 * time.Minute, displaced: true}, 60 * s, retryState{delay: 2 * s, displaced: 3}, true},
		// Proves SPEC §5: each displacement after three in a row has the alarm's cause again.
		{"fourth displacement in a row", retryState{delay: 16 * s, displaced: 3}, attemptEnd{displaced: true}, 60 * s, retryState{delay: 32 * s, displaced: 3}, true},
		// Proves SPEC §5: after three displacements in a row every wait is the longest delay.
		{"failure after the run", retryState{delay: 2 * s, displaced: 3}, attemptEnd{}, 60 * s, retryState{delay: 4 * s, displaced: 3}, false},
		// Proves SPEC §5: after three displacements in a row a tunnel shorter than ten minutes keeps the longest delay.
		{"nine minutes after the run", retryState{delay: 2 * s, displaced: 3}, attemptEnd{lasted: 9 * time.Minute}, 60 * s, retryState{delay: 2 * s, displaced: 3}, false},
		// Proves SPEC §5: a tunnel that lasted ten minutes ends the run, and the delay is back to one second.
		{"calm tunnel", retryState{delay: 4 * s, displaced: 3}, attemptEnd{lasted: 10 * time.Minute}, s, retryState{delay: 2 * s}, false},
		// Proves SPEC §5: a displacement after a calm tunnel starts a new count.
		{"displaced after a calm tunnel", retryState{delay: 4 * s, displaced: 3}, attemptEnd{lasted: 10 * time.Minute, displaced: true}, 60 * s, retryState{delay: 2 * s, displaced: 1}, false},
		// Proves SPEC §5: displacements with a calm tunnel between them are not in a row.
		{"not in a row", retryState{delay: 4 * s, displaced: 2}, attemptEnd{lasted: 10 * time.Minute, displaced: true}, 60 * s, retryState{delay: 2 * s, displaced: 1}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wait, out, alarm := rt.next(c.in, c.end)
			if wait != c.wait || out != c.out || alarm != c.alarm {
				t.Fatalf("got %v %+v %v; want %v %+v %v", wait, out, alarm, c.wait, c.out, c.alarm)
			}
		})
	}
}

// Proves SPEC §5: the reconnection settings default to one second, sixty
// seconds, one minute, three in a row and ten minutes, and the longest delay
// is never below the least.
func TestReconnectDefaults(t *testing.T) {
	got := Config{}.reconnectTimes()
	want := reconnectTimes{min: time.Second, max: time.Minute, reset: time.Minute, run: 3, calm: 10 * time.Minute}
	if got != want {
		t.Fatalf("defaults %+v", got)
	}
	if got := (Config{ReconnectMin: 2 * time.Minute}).reconnectTimes(); got.max != 2*time.Minute {
		t.Fatalf("max %v below min", got.max)
	}
}

func TestJitter(t *testing.T) {
	first := func(int64) int64 { return 0 }
	last := func(k int64) int64 { return k - 1 }
	cases := []struct {
		name string
		d    time.Duration
		n    func(int64) int64
		want time.Duration
	}{
		// Proves SPEC §5: a wait is at least half the delay.
		{"least", time.Second, first, 500 * time.Millisecond},
		// Proves SPEC §5: a wait is at most the whole delay.
		{"most", time.Second, last, time.Second},
		// Proves SPEC §5: a wait is at least half the delay, for an odd delay.
		{"odd least", 3, first, 2},
		// Proves SPEC §5: a wait is at most the whole delay, for an odd delay.
		{"odd most", 3, last, 3},
		// Proves SPEC §5: no delay, no wait.
		{"zero", 0, last, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := jitter(c.d, c.n); got != c.want {
				t.Fatalf("got %v; want %v", got, c.want)
			}
		})
	}
}

// Proves SPEC §5: each wait is a random time between half the delay and all
// of it, and not always the same.
func TestJitterRandom(t *testing.T) {
	seen := map[time.Duration]bool{}
	for range 1000 {
		w := jitter(time.Minute, rand.Int64N)
		if w < 30*time.Second || w > time.Minute {
			t.Fatalf("wait %v outside half to all of a minute", w)
		}
		seen[w] = true
	}
	if len(seen) < 100 {
		t.Fatalf("only %d different waits in 1000", len(seen))
	}
}

// inBand fails the test unless w is between half of d and all of it.
func inBand(t *testing.T, w, d time.Duration) {
	t.Helper()
	if w < d/2 || w > d {
		t.Fatalf("wait %v; want between %v and %v", w, d/2, d)
	}
}

// reconnectFast gives blue millisecond delays.
func reconnectFast(least, most time.Duration) func(*Config) {
	return func(c *Config) { c.ReconnectMin, c.ReconnectMax = least, most }
}

// stillRunning fails the test if Run has returned.
func (f *fixture) stillRunning() {
	f.t.Helper()
	select {
	case err := <-f.done:
		f.t.Fatalf("Run returned %v", err)
	default:
	}
}

// Proves SPEC §10: when the tunnel ends, blue connects again; the grant in
// force and the certificate in hand stay, the name is served on the new
// tunnel without a new certificate, the certificate source is told each time
// a tunnel is up, and a report is sent as soon as the tunnel is back.
func TestReconnectAfterTunnelEnds(t *testing.T) {
	f := startFixture(t, fixtureOpts{config: reconnectFast(20*time.Millisecond, 40*time.Millisecond)})
	svc := okService(t)
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)))
	f.waitServing("app.example.test")
	if res, body := get(t, f.client("app.example.test", false), "https://app.example.test/", nil); res.StatusCode != http.StatusOK || body != "hello from the service" {
		t.Fatalf("before: %d %q", res.StatusCode, body)
	}
	f.endTunnel()
	if o := f.blue.Overview(); o.TunnelUp || o.Grant == nil {
		t.Fatalf("with the tunnel down: %+v", o)
	}
	before := f.reportCount()
	f.nextTunnel()
	testutil.Eventually(t, within, "the tunnel up again", func() bool { return f.blue.Overview().TunnelUp })
	f.waitServing("app.example.test")
	if res, body := get(t, f.client("app.example.test", true), "https://app.example.test/", nil); res.StatusCode != http.StatusOK || body != "hello from the service" {
		t.Fatalf("after: %d %q", res.StatusCode, body)
	}
	if issued, ups := f.fake.counts(); issued != 1 || ups != 2 {
		t.Fatalf("%d certificates issued and %d tunnels told; want 1 and 2", issued, ups)
	}
	testutil.Eventually(t, within, "a report on the new tunnel", func() bool { return f.reportCount() > before })
	f.stillRunning()
}

// Proves SPEC §4, §5: a machine that cannot reach red at the start keeps
// trying, with a delay that doubles from the least to the longest, each wait
// between half the delay and all of it, says the tunnel is down meanwhile,
// and connects once red is there.
func TestUnreachableAtStartThenReachable(t *testing.T) {
	ms := time.Millisecond
	f := startFixture(t, fixtureOpts{noTunnel: true, failDials: 5, config: reconnectFast(10*ms, 40*ms)})
	for _, d := range []time.Duration{10 * ms, 20 * ms, 40 * ms, 40 * ms, 40 * ms} {
		inBand(t, f.nextWait(), d)
		if f.blue.Overview().TunnelUp {
			t.Fatal("tunnel up while red cannot be reached")
		}
	}
	f.nextTunnel()
	testutil.Eventually(t, within, "the tunnel up", func() bool { return f.blue.Overview().TunnelUp })
	if n := f.dials.Load(); n != 6 {
		t.Fatalf("%d dials; want 6", n)
	}
	f.stillRunning()
}

// Proves SPEC §5: a tunnel that stayed up a minute puts the delay back to
// the least; one that did not lets it go on doubling.
func TestReconnectDelayReset(t *testing.T) {
	ms := time.Millisecond
	f := startFixture(t, fixtureOpts{noTunnel: true, failDials: 2, config: reconnectFast(10*ms, time.Second)})
	inBand(t, f.nextWait(), 10*ms)
	inBand(t, f.nextWait(), 20*ms)
	f.nextTunnel()
	f.endTunnel() // up for no time at all
	inBand(t, f.nextWait(), 40*ms)
	f.nextTunnel()
	f.clock.Advance(time.Minute)
	f.endTunnel()
	inBand(t, f.nextWait(), 10*ms)
	f.nextTunnel()
}

// Proves SPEC §4, §10: a statement refused counts as a failed attempt; blue
// tries again and takes the tunnel whose statement it accepts.
func TestStatementRefusedThenAccepted(t *testing.T) {
	f := startFixture(t, fixtureOpts{
		noTunnel: true,
		statementFor: func(f *fixture, n int64) []byte {
			if n == 1 {
				return statementEnv(t, f.admin, "tunnel.other.test", f.redID.Public())
			}
			return statementEnv(t, f.admin, testTunnel, f.redID.Public())
		},
		config: reconnectFast(10*time.Millisecond, 20*time.Millisecond),
	})
	inBand(t, f.nextWait(), 10*time.Millisecond)
	f.nextTunnel()
	testutil.Eventually(t, within, "the tunnel up", func() bool { return f.blue.Overview().TunnelUp })
	if s := f.blue.Status(); s.Refused != 1 || s.Statement.Serial != 1 {
		t.Fatalf("status %+v; want one refusal and the statement accepted", s)
	}
}

// Proves SPEC §10: a displaced machine counts the displacement, keeps the
// count in its memory, reports it, and waits the longest delay before it
// tries again.
func TestDisplacedWaitsLongest(t *testing.T) {
	dir := newState(t)
	f := startFixture(t, fixtureOpts{state: dir, config: func(c *Config) {
		reconnectFast(time.Millisecond, 100*time.Millisecond)(c)
		c.ReportSoon = 10 * time.Millisecond
	}})
	f.displace()
	inBand(t, f.nextWait(), 100*time.Millisecond)
	if n := f.blue.Status().Displacements; n != 1 {
		t.Fatalf("%d displacements counted", n)
	}
	if m, err := readMemory(dir); err != nil || m.Displacements != 1 {
		t.Fatalf("memory: %+v %v", m, err)
	}
	f.nextTunnel()
	f.waitReport("the displacement reported", func(r *grant.Report) bool { return r.Counts.Displacements == 1 })
}

// Proves SPEC §5: three displacements in a row raise the alarm once (its
// rate limit holds the later ones back), and blue keeps to the longest delay
// until a tunnel has lasted ten minutes; a tunnel that ends without the
// message is not a displacement.
func TestDisplacedInARow(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		withAlarm(sink)(c)
		reconnectFast(time.Millisecond, 200*time.Millisecond)(c)
	}})
	for i := range 5 {
		if i > 0 {
			f.nextTunnel()
		}
		f.displace()
		inBand(t, f.nextWait(), 200*time.Millisecond)
		want := 0
		if i >= 2 {
			want = 1
		}
		if n := raised(f.log, alarmDisplaced, ""); n != want {
			t.Fatalf("after %d displacements, %d alarms; want %d", i+1, n, want)
		}
	}
	testutil.Eventually(t, within, "the alarm program told", func() bool { return sink.count(alarmPrefix+alarmDisplaced) == 1 })

	// An ordinary end: not counted, and the wait is still the longest.
	f.nextTunnel()
	f.endTunnel()
	inBand(t, f.nextWait(), 200*time.Millisecond)
	// A tunnel that lasted ten minutes ends the run.
	f.nextTunnel()
	f.clock.Advance(10 * time.Minute)
	f.endTunnel()
	inBand(t, f.nextWait(), time.Millisecond)
	f.nextTunnel()
	if s := f.blue.Status(); s.Displacements != 5 {
		t.Fatalf("%d displacements counted; want 5", s.Displacements)
	}
	if n := sink.count(alarmPrefix + alarmDisplaced); n != 1 {
		t.Fatalf("%d alarms; want 1", n)
	}
}

// Proves SPEC §5, §10: a hostile red that says "displaced" on every tunnel
// at once costs blue the longest delay between attempts and nothing more:
// blue keeps trying, round after round.
func TestHostileRedDisplacesEveryTunnel(t *testing.T) {
	f := startFixture(t, fixtureOpts{config: reconnectFast(time.Millisecond, 10*time.Millisecond)})
	const rounds = 20
	for i := range rounds {
		if i > 0 {
			f.nextTunnel()
		}
		f.displace()
		inBand(t, f.nextWait(), 10*time.Millisecond)
	}
	f.nextTunnel()
	if s := f.blue.Status(); s.Displacements != rounds {
		t.Fatalf("%d displacements; want %d", s.Displacements, rounds)
	}
	f.stillRunning()
}

// Proves SPEC §10: nothing of a tunnel outlives it: after many reconnections,
// each with requests served, blue runs no more goroutines than after one.
func TestReconnectNoLeak(t *testing.T) {
	f, _ := startData(t, reconnectFast(time.Millisecond, 2*time.Millisecond), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	round := func() {
		for _, h2 := range []bool{false, true} {
			c := f.client("app.example.test", h2)
			if res, _ := get(t, c, "https://app.example.test/", nil); res.StatusCode != http.StatusOK {
				t.Fatalf("status %d", res.StatusCode)
			}
			c.CloseIdleConnections()
		}
	}
	settled := func() int {
		last := -1
		testutil.Eventually(t, within, "goroutines settled", func() bool {
			n := runtime.NumGoroutine()
			ok := n == last
			last = n
			return ok
		})
		return last
	}
	round()
	f.endTunnel()
	f.nextTunnel()
	round()
	base := settled()
	for range 10 {
		f.endTunnel()
		f.nextTunnel()
		round()
	}
	testutil.Eventually(t, within, "goroutines back to where they were", func() bool { return runtime.NumGoroutine() <= base })
}
