package blue

import (
	"context"
	"crypto/x509"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §5: blue renews when half the life remains, looks hourly, and
// takes three at once, restarts at most every fifteen minutes and every four
// hours once under two days, unless configured otherwise.
func TestCertTimes(t *testing.T) {
	def := Config{}.certTimes()
	if def.renewWhenLeft != 0.5 || def.checkEvery != time.Hour || def.atOnce != 3 ||
		def.restartEvery != 15*time.Minute || def.urgentEvery != 4*time.Hour {
		t.Fatalf("defaults %+v", def)
	}
	for _, r := range []float64{-1, 1, 2} {
		if got := (Config{RenewWhenLeft: r}).certTimes().renewWhenLeft; got != 0.5 {
			t.Errorf("RenewWhenLeft %v gives %v; want 0.5", r, got)
		}
	}
	set := Config{RenewWhenLeft: 0.25, CertCheckEvery: time.Second, CertsAtOnce: 1, CertRestartEvery: time.Minute, CertUrgentEvery: time.Hour}.certTimes()
	if set.renewWhenLeft != 0.25 || set.checkEvery != time.Second || set.atOnce != 1 || set.restartEvery != time.Minute || set.urgentEvery != time.Hour {
		t.Fatalf("set %+v", set)
	}
}

func nameList(t *testing.T, ss ...string) []certSubject {
	t.Helper()
	out := make([]certSubject, len(ss))
	for i, s := range ss {
		out[i] = nameSub(t, s)
	}
	return out
}

func TestMayStart(t *testing.T) {
	cases := []struct {
		what    string
		waiting []string
		holding int
		want    []string
	}{
		// Proves SPEC §5: at most three names are in their first attempt at once.
		{"five waiting, none holding", []string{"e.example.test", "c.example.test", "a.example.test", "d.example.test", "b.example.test"}, 0, []string{"a.example.test", "b.example.test", "c.example.test"}},
		// Proves SPEC §5: names take their turn in ascending order as places free up.
		{"one place free", []string{"d.example.test", "e.example.test"}, 2, []string{"d.example.test"}},
		// Proves SPEC §5: at most three names are in their first attempt at once.
		{"no place free", []string{"d.example.test"}, 3, nil},
		// Proves SPEC §5: at most three names are in their first attempt at once.
		{"more holding than places", []string{"d.example.test"}, 4, nil},
		// Proves SPEC §5: a name waiting its turn starts when a place is free.
		{"fewer waiting than places", []string{"b.example.test"}, 0, []string{"b.example.test"}},
	}
	for _, c := range cases {
		got := mayStart(nameList(t, c.waiting...), c.holding, 3)
		var gs []string
		for _, n := range got {
			gs = append(gs, n.String())
		}
		if !slices.Equal(gs, c.want) {
			t.Errorf("%s: got %v want %v", c.what, gs, c.want)
		}
	}
}

func TestRestartOnChange(t *testing.T) {
	const every = 15 * time.Minute
	now := 2 * time.Hour
	cases := []struct {
		what string
		v    certView
		want bool
	}{
		// Proves SPEC §5: the delay starts again when the tunnel reconnects or a new grant arrives.
		{"failing, no certificate, never restarted", certView{failing: true}, true},
		// Proves SPEC §5: a name is restarted not more than once in fifteen minutes.
		{"restarted 14 minutes ago", certView{failing: true, restarted: true, lastRestart: now - 14*time.Minute}, false},
		// Proves SPEC §5: a name is restarted not more than once in fifteen minutes.
		{"restarted 15 minutes ago", certView{failing: true, restarted: true, lastRestart: now - every}, true},
		// Proves SPEC §5: a name that holds a valid certificate is not restarted.
		{"valid certificate in hand", certView{failing: true, valid: true, left: time.Hour}, false},
		// Proves SPEC §5: only a name in the library's retry loop is restarted.
		{"not failing", certView{}, false},
		// Proves SPEC §5: a name waiting its turn has no job to restart.
		{"waiting its turn", certView{failing: true, waiting: true}, false},
	}
	for _, c := range cases {
		if got := restartOnChange(c.v, now, every); got != c.want {
			t.Errorf("%s: got %v want %v", c.what, got, c.want)
		}
	}
}

func TestRestartUrgent(t *testing.T) {
	const every = 4 * time.Hour
	now := 10 * time.Hour
	cases := []struct {
		what string
		v    certView
		want bool
	}{
		// Proves SPEC §5: once a certificate has less than two days left and is still failing, blue starts the delays again.
		{"under two days, failing, never restarted", certView{valid: true, left: 47 * time.Hour, failing: true}, true},
		// Proves SPEC §5: the delays start again every four hours, not more often.
		{"restarted 3h59m ago", certView{valid: true, left: time.Hour, failing: true, urgent: true, lastUrgent: now - every + time.Minute}, false},
		// Proves SPEC §5: the delays start again every four hours.
		{"restarted four hours ago", certView{valid: true, left: time.Hour, failing: true, urgent: true, lastUrgent: now - every}, true},
		// Proves SPEC §5: the rule is for less than two days left.
		{"two days left", certView{valid: true, left: 48 * time.Hour, failing: true}, false},
		// Proves SPEC §5: the rule is for a certificate still failing to renew.
		{"not failing", certView{valid: true, left: time.Hour}, false},
		// Proves SPEC §5: the rule is for a certificate in hand; one with none is restartOnChange's.
		{"no certificate", certView{failing: true}, false},
		// Proves SPEC §5: a name waiting its turn has no job to restart.
		{"waiting its turn", certView{valid: true, left: time.Hour, failing: true, waiting: true}, false},
		// Proves SPEC §5: the four-hour rule does not count the fifteen-minute rule's restarts.
		{"restarted on a tunnel a minute ago", certView{valid: true, left: time.Hour, failing: true, restarted: true, lastRestart: now - time.Minute}, true},
	}
	for _, c := range cases {
		if got := restartUrgent(c.v, now, every); got != c.want {
			t.Errorf("%s: got %v want %v", c.what, got, c.want)
		}
	}
}

func TestLatestValid(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	leaf := func(from, to time.Duration) *x509.Certificate {
		return &x509.Certificate{NotBefore: now.Add(from), NotAfter: now.Add(to)}
	}
	cases := []struct {
		what   string
		leaves []*x509.Certificate
		want   int
	}{
		// Proves SPEC §5: a renewed certificate replaces the old one: the one valid now that expires last is served.
		{"old and renewed", []*x509.Certificate{leaf(-time.Hour, time.Hour), leaf(-time.Minute, 3*time.Hour)}, 1},
		// Proves SPEC §5: a renewed certificate replaces the old one, whatever the cache's order.
		{"renewed and old", []*x509.Certificate{leaf(-time.Minute, 3*time.Hour), leaf(-time.Hour, time.Hour)}, 0},
		// Proves SPEC §5: a name whose certificate has expired is not served; there is no fallback.
		{"only expired", []*x509.Certificate{leaf(-2*time.Hour, -time.Hour)}, -1},
		// Proves SPEC §5: a name whose certificate has expired is not served; there is no fallback.
		{"expiring this instant", []*x509.Certificate{leaf(-2*time.Hour, 0)}, -1},
		// Proves SPEC §5: a certificate not yet valid by blue's time is not served.
		{"not yet valid, later expiry", []*x509.Certificate{leaf(-time.Hour, time.Hour), leaf(time.Minute, 5*time.Hour)}, 0},
		// Proves SPEC §5: a name with no certificate is not served.
		{"none", nil, -1},
		// Proves SPEC §5: a name with no certificate is not served.
		{"no leaf", []*x509.Certificate{nil}, -1},
	}
	for _, c := range cases {
		if got := latestValid(c.leaves, now); got != c.want {
			t.Errorf("%s: got %d want %d", c.what, got, c.want)
		}
	}
}

// fakeWork stands in for the library's asynchronous calls in a magic's jobs:
// each job records its context and waits until it is cancelled. The test
// plays the library's events itself (fail, obtain).
type fakeWork struct {
	mu   sync.Mutex
	ctxs map[string][]context.Context
	// open is the jobs in their first attempt, by the test's own account;
	// maxOpen the most there have been at once.
	open    map[context.Context]bool
	maxOpen int
}

func (w *fakeWork) work(ctx context.Context, n certSubject) {
	w.mu.Lock()
	w.ctxs[n.String()] = append(w.ctxs[n.String()], ctx)
	w.open[ctx] = true
	w.maxOpen = max(w.maxOpen, len(w.open))
	w.mu.Unlock()
	<-ctx.Done()
	w.mu.Lock()
	delete(w.open, ctx)
	w.mu.Unlock()
}

func (w *fakeWork) starts(name string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.ctxs[name])
}

// last returns the context of name's latest job.
func (w *fakeWork) last(t *testing.T, name string) context.Context {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	cs := w.ctxs[name]
	if len(cs) == 0 {
		t.Fatalf("%s has no job", name)
	}
	return cs[len(cs)-1]
}

func (w *fakeWork) most() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.maxOpen
}

// endFirst marks ctx's first attempt as ended in the test's account.
func (w *fakeWork) endFirst(ctx context.Context) {
	w.mu.Lock()
	delete(w.open, ctx)
	w.mu.Unlock()
}

// magicRig is a machine, not running, with certmagic's source whose jobs are
// a fakeWork, and a test clock.
type magicRig struct {
	t     *testing.T
	p     *portal
	m     *magic
	w     *fakeWork
	clock *testutil.Clock
	admin signed.Signer
	log   *recorder
	ca    *testCA
	grant int64
	// authorities are those every grant of the rig lists.
	authorities []string
}

func newMagicRig(t *testing.T) *magicRig {
	t.Helper()
	dir := newState(t)
	if _, err := initWithAccount(dir); err != nil {
		t.Fatal(err)
	}
	r := &magicRig{t: t, clock: testutil.NewClock(time.Now()), admin: newAdmin(t), log: &recorder{}, ca: newTestCA(t)}
	b, err := New(Config{
		State: dir, TunnelAddr: testTunnel + ":443", TunnelName: mustName(t, testTunnel), AdminKey: r.admin.Public(),
		Authority: Authority{DirectoryURL: "https://127.0.0.1:1/dir", Profile: "shortlived"},
		Clock:     r.clock, Log: slog.New(r.log), AllowPorts: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.p = b.impl
	src, err := newMagic(r.p)
	if err != nil {
		t.Fatal(err)
	}
	r.m = src.(*magic)
	r.w = &fakeWork{ctxs: map[string][]context.Context{}, open: map[context.Context]bool{}}
	r.m.jobs.work = r.w.work
	t.Cleanup(r.m.stop)
	r.p.mu.Lock()
	r.p.certs = r.m
	r.p.mu.Unlock()
	return r
}

// sendGrant puts in force a grant serving ss, as a grant from the tunnel is.
func (r *magicRig) sendGrant(ss ...string) {
	r.t.Helper()
	r.grant++
	var es []grant.Entry
	for _, s := range ss {
		es = append(es, static(s, grant.AccessOpen, 8080))
	}
	if !r.p.applyGrant(grantFor(r.t, r.admin, r.p.pub.Portal, r.grant, es, nil), r.m) {
		r.t.Fatal("grant not accepted")
	}
}

// fail plays the library's event for a failed attempt in the job whose
// context ctx is (or, with context.Background, in its maintenance).
func (r *magicRig) fail(ctx context.Context, name string) {
	r.w.endFirst(ctx)
	_ = r.m.onEvent(ctx, eventFailed, map[string]any{"identifier": name, "error": error(errTestUnreachable)})
}

func (r *magicRig) obtain(ctx context.Context, name string) {
	r.w.endFirst(ctx)
	_ = r.m.onEvent(ctx, eventObtained, map[string]any{"identifier": name, "renewal": false})
}

// hold puts a certificate for name valid for life in the cache.
func (r *magicRig) hold(name string, life time.Duration) {
	r.t.Helper()
	c, err := r.ca.issueFor(name, r.p.keys.cert, life)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.m.cfg.CacheUnmanagedTLSCertificate(context.Background(), *c, nil); err != nil {
		r.t.Fatal(err)
	}
}

// job returns the id of name's current job and whether it waits its turn.
func (r *magicRig) job(name string) (id uint64, waiting bool) {
	r.m.jobs.mu.Lock()
	defer r.m.jobs.mu.Unlock()
	j, ok := r.m.jobs.jobs[nameSub(r.t, name)]
	if !ok {
		r.t.Fatalf("%s not kept", name)
	}
	return j.id, j.waiting
}

func (r *magicRig) waitStarts(name string, n int) {
	r.t.Helper()
	testutil.Eventually(r.t, within, name+" started", func() bool { return r.w.starts(name) == n })
}

// Proves SPEC §5: after losing its state, blue obtains its certificates a
// few at a time: at most three names are in their first attempt at once, in
// ascending order; a name gives up its place when its first attempt ends,
// by failure or success, and goes on retrying without it; the others follow
// as places free up; a name removed while it waits never starts; a restart
// waits its turn like a first start.
func TestCertsThreeAtOnce(t *testing.T) {
	r := newMagicRig(t)
	const a, b, c, d, e, f = "a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test", "f.example.test"
	r.m.set(nameList(t, e, c, a, d, b))
	for _, n := range []string{a, b, c} {
		r.waitStarts(n, 1)
	}
	for _, n := range []string{d, e} {
		if _, waiting := r.job(n); !waiting {
			t.Fatalf("%s started with three in their first attempt", n)
		}
	}
	// e is removed while it waits.
	r.m.set(nameList(t, a, b, c, d))
	// a's first attempt fails: it keeps its job, and d takes its place.
	r.fail(r.w.last(t, a), a)
	r.waitStarts(d, 1)
	if r.w.last(t, a).Err() != nil {
		t.Fatal("a's job ended when its first attempt failed")
	}
	// c succeeds; b fails. Nothing waits.
	r.obtain(r.w.last(t, c), c)
	r.fail(r.w.last(t, b), b)
	// A new grant adds f, and restarts a and b, which are failing with no
	// certificate: of the three, two places are free (d holds one), and a
	// and b take them first.
	r.m.set(nameList(t, a, b, c, d, f))
	r.waitStarts(a, 2)
	r.waitStarts(b, 2)
	if _, waiting := r.job(f); !waiting {
		t.Fatal("f started with three in their first attempt")
	}
	// d's first attempt fails, and f follows.
	r.fail(r.w.last(t, d), d)
	r.waitStarts(f, 1)
	if n := r.w.starts(e); n != 0 {
		t.Fatalf("e, removed while it waited, started %d times", n)
	}
	if n := r.w.starts(c); n != 1 {
		t.Fatalf("c, which succeeded, started %d times", n)
	}
	if most := r.w.most(); most > 3 {
		t.Fatalf("%d first attempts were under way at once", most)
	}
}

// Proves SPEC §5: the delay starts again when the tunnel reconnects or a new
// grant arrives, for a name failing with no certificate in hand, but for one
// name not more than once in fifteen minutes; a name that holds a valid
// certificate is not restarted; a restart is not a failure, and the failure
// count in the report survives it.
func TestCertRestarts(t *testing.T) {
	r := newMagicRig(t)
	const a, b = "a.example.test", "b.example.test"
	r.sendGrant(a, b)
	r.waitStarts(a, 1)
	r.waitStarts(b, 1)
	// b holds a valid certificate, and its renewal fails; a has none and
	// fails.
	r.hold(b, 30*24*time.Hour)
	r.fail(r.w.last(t, b), b)
	first := r.w.last(t, a)
	r.fail(first, a)
	idB, _ := r.job(b)

	r.m.tunnelUp()
	r.waitStarts(a, 2)
	if first.Err() == nil {
		t.Fatal("a's old job was not cancelled")
	}
	// The cancelled job's attempt, cut short, is not a failure.
	r.fail(first, a)
	if got := r.m.attempts(nameSub(t, a)); got.failures != 1 || got.lastError != certErrUnreachable {
		t.Fatalf("after a restart a's attempts are %+v; want one failure", got)
	}
	rep := r.p.currentReport()
	if c, ok := certFor(rep, a); !ok || c.Failures != 1 || c.LastError != certErrUnreachable || c.NotAfter != 0 {
		t.Fatalf("report after a restart: %+v", c)
	}
	if id, _ := r.job(b); id != idB {
		t.Fatal("b, holding a valid certificate, was restarted")
	}

	// Again within fifteen minutes: nothing.
	idA, _ := r.job(a)
	r.clock.Advance(14 * time.Minute)
	r.m.tunnelUp()
	r.sendGrant(a, b)
	if id, _ := r.job(a); id != idA {
		t.Fatal("a was restarted twice within fifteen minutes")
	}
	// Fifteen minutes after the restart, a new grant restarts it.
	r.clock.Advance(time.Minute)
	r.sendGrant(a, b)
	r.waitStarts(a, 3)
	if r.w.starts(b) != 1 {
		t.Fatal("b, holding a valid certificate, was restarted")
	}
	// The restarted job's first failure counts; a success resets the count.
	r.fail(r.w.last(t, a), a)
	if got := r.m.attempts(nameSub(t, a)).failures; got != 2 {
		t.Fatalf("failures %d; want 2", got)
	}
	r.obtain(r.w.last(t, a), a)
	if got := r.m.attempts(nameSub(t, a)); got.failures != 0 || got.lastError != "" {
		t.Fatalf("after a success a's attempts are %+v", got)
	}
	if n := r.log.count("certificate attempts started again"); n != 2 {
		t.Fatalf("logged %d restarts; want 2", n)
	}
}

// Proves SPEC §5: once a certificate has less than two days left and its
// renewal is still failing, blue starts the delays again every four hours,
// measured, and not more often; a certificate with more left is left to the
// library.
func TestCertUrgentRestart(t *testing.T) {
	r := newMagicRig(t)
	const a, b = "a.example.test", "b.example.test"
	r.sendGrant(a, b)
	r.waitStarts(a, 1)
	r.waitStarts(b, 1)
	// Both are loaded; their first attempts end. a has 36 hours left, b
	// three days; the library's maintenance fails to renew either.
	r.hold(a, 36*time.Hour)
	r.hold(b, 72*time.Hour)
	r.obtain(r.w.last(t, a), a)
	r.obtain(r.w.last(t, b), b)
	r.fail(context.Background(), a)
	r.fail(context.Background(), b)

	r.m.tick()
	r.waitStarts(a, 2)
	id, _ := r.job(a)
	for _, step := range []time.Duration{0, time.Hour, 2*time.Hour + 59*time.Minute} {
		r.clock.Advance(step)
		r.m.tick()
		if got, _ := r.job(a); got != id {
			t.Fatalf("restarted again %v after the last", step)
		}
	}
	r.clock.Advance(time.Minute)
	r.m.tick()
	r.waitStarts(a, 3)
	// A tunnel coming up does not restart a name with a valid certificate,
	// and does not reset the four hours.
	r.m.tunnelUp()
	r.clock.Advance(time.Hour)
	r.m.tick()
	if r.w.starts(a) != 3 {
		t.Fatal("restarted within four hours")
	}
	if r.w.starts(b) != 1 {
		t.Fatal("a certificate with three days left was restarted")
	}
	// The renewal succeeds: no more restarts.
	r.obtain(r.w.last(t, a), a)
	r.clock.Advance(4 * time.Hour)
	r.m.tick()
	if r.w.starts(a) != 3 {
		t.Fatal("restarted after the renewal succeeded")
	}
}
