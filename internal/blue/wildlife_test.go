package blue

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// Proves SPEC §8: if the tunnel reconnects while the order is pending, blue sends the value again on the new tunnel and waits for red's confirmation of it there; the wait is the same one, not a new one, and the order goes on.
func TestSolverResendsOnReconnect(t *testing.T) {
	f := solverFixture(t, time.Hour)
	chal := hiveChallenge("token.thumbprint")
	value := chal.DNS01KeyAuthorization()
	done := present(f, chal)
	f.waitChallenge(tunnel.TypeChallenge, 1)

	f.endTunnel()
	f.nextTunnel()
	m := f.waitChallenge(tunnel.TypeChallenge, 2)
	if m.Value != value {
		t.Fatal("the value sent again is another one")
	}
	if !stillWaiting(done) {
		t.Fatalf("Present returned before red confirmed on the new tunnel: %v", <-done)
	}
	// Red's confirmation on the new tunnel ends the wait.
	f.served(value)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Present: %v", err)
		}
	case <-time.After(within):
		t.Fatal("Present did not return after red confirmed on the new tunnel")
	}
	if n := len(f.challengeMessages(tunnel.TypeChallenge)); n != 2 {
		t.Fatalf("%d challenges sent; want 2", n)
	}
}

// Proves SPEC §8: if the tunnel ends while the order is pending and none comes back before the limit, the attempt fails at the limit, measured on blue's steady clock and not before, and the library's retry takes over.
func TestSolverTunnelNeverBack(t *testing.T) {
	const limit = time.Hour
	f := solverFixture(t, limit)
	f.failDials.Store(1 << 30)
	done := present(f, hiveChallenge("token.thumbprint"))
	f.waitChallenge(tunnel.TypeChallenge, 1)
	f.endTunnel()
	f.clock.Advance(limit - time.Second)
	if !stillWaiting(done) {
		t.Fatalf("Present returned before the limit: %v", <-done)
	}
	f.clock.Advance(time.Second)
	select {
	case err := <-done:
		if !errors.Is(err, errChallengeTunnelEnded) {
			t.Fatalf("Present: %v; want %v", err, errChallengeTunnelEnded)
		}
	case <-time.After(within):
		t.Fatal("Present did not fail at the limit")
	}
}

// Proves SPEC §8 ("A value is sent again when the tunnel comes back ... all within the one wait of ten seconds, which a reconnection does not lengthen"): a send on the tunnel that came back is given what is left of the wait, not the whole wait again: a tunnel whose send never completes ends the attempt at the limit.
func TestSolverResendWithinTheWait(t *testing.T) {
	const limit = time.Hour
	const left = 200 * time.Millisecond
	f := solverFixture(t, limit)
	sends := 0
	gaveUp := make(chan struct{})
	solver := challengeSolver{p: f.blue.impl, send: func(ctx context.Context, tb *tunnel.Blue, m tunnel.Message) error {
		sends++
		if sends == 1 {
			return tb.Send(ctx, m)
		}
		// The tunnel that came back takes nothing.
		<-ctx.Done()
		close(gaveUp)
		return ctx.Err()
	}}
	done := make(chan error, 1)
	go func() { done <- solver.Present(context.Background(), hiveChallenge("token.thumbprint")) }()
	f.waitChallenge(tunnel.TypeChallenge, 1)
	f.endTunnel()
	f.clock.Advance(limit - left)
	f.nextTunnel()
	select {
	case <-gaveUp:
	case <-time.After(within):
		t.Fatalf("a send on the tunnel that came back outlasted what was left of the wait (%v)", left)
	}
	f.clock.Advance(left)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Present succeeded")
		}
	case <-time.After(within):
		t.Fatal("Present did not fail at the limit")
	}
}

// wildRig is the rig of the certificate jobs with a grant in force that
// holds the wildcard "hive" and a static name.
func wildRig(t *testing.T) (*magicRig, certSubject) {
	t.Helper()
	r := newMagicRig(t)
	r.sendWildcardGrant("a.example.test")
	wild := wildSub(t, hiveBase)
	r.waitStarts(hiveWild, 1)
	return r, wild
}

// Proves SPEC §5: the wildcard's certificate has the static name's back-off: the delay starts again when the tunnel reconnects or a grant arrives, but for it not more than once in fifteen minutes; a restart is not a failure, and the failure count survives it; a success resets the count.
func TestWildcardRestartRules(t *testing.T) {
	r, wild := wildRig(t)
	first := r.w.last(t, hiveWild)
	r.fail(first, hiveWild)

	r.m.tunnelUp()
	r.waitStarts(hiveWild, 2)
	if first.Err() == nil {
		t.Fatal("the wildcard's old job was not cancelled")
	}
	// The cancelled job's attempt, cut short, is not a failure.
	r.fail(first, hiveWild)
	if got := r.m.attempts(wild); got.failures != 1 {
		t.Fatalf("after a restart the wildcard's attempts are %+v; want one failure", got)
	}
	// Again within fifteen minutes: nothing, for a tunnel or for a grant.
	r.clock.Advance(14 * time.Minute)
	r.m.tunnelUp()
	r.sendWildcardGrant("a.example.test")
	if n := r.w.starts(hiveWild); n != 2 {
		t.Fatalf("the wildcard started %d times within fifteen minutes; want 2", n)
	}
	// After them, it restarts.
	r.clock.Advance(time.Minute)
	r.m.tunnelUp()
	r.waitStarts(hiveWild, 3)
	r.fail(r.w.last(t, hiveWild), hiveWild)
	if got := r.m.attempts(wild).failures; got != 2 {
		t.Fatalf("failures %d; want 2", got)
	}
	r.obtain(r.w.last(t, hiveWild), hiveWild)
	if got := r.m.attempts(wild); got.failures != 0 || got.lastError != "" {
		t.Fatalf("after a success the wildcard's attempts are %+v", got)
	}
}

// Proves SPEC §5: once the wildcard's certificate has less than two days left and its renewal is still failing, blue starts the delays again every four hours, measured, and not more often.
func TestWildcardUrgentRestart(t *testing.T) {
	r, _ := wildRig(t)
	r.holdWild(hiveWild, 36*time.Hour)
	first := r.w.last(t, hiveWild)
	r.fail(first, hiveWild)
	r.m.tick()
	r.waitStarts(hiveWild, 2)
	if first.Err() == nil {
		t.Fatal("the wildcard's old job was not cancelled")
	}
	r.fail(r.w.last(t, hiveWild), hiveWild)
	r.clock.Advance(3*time.Hour + 59*time.Minute)
	r.m.tick()
	if n := r.w.starts(hiveWild); n != 2 {
		t.Fatalf("restarted %d times within four hours; want 2", n)
	}
	r.clock.Advance(time.Minute)
	r.m.tick()
	r.waitStarts(hiveWild, 3)
}

// holdWild puts a certificate for the wildcard identifier id, valid for
// life, in the cache of the wildcard's configuration.
func (r *magicRig) holdWild(id string, life time.Duration) {
	r.t.Helper()
	c, err := r.ca.issueFor(id, r.p.keys.cert, life)
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.m.dnsCfg.CacheUnmanagedTLSCertificate(context.Background(), *c, nil); err != nil {
		r.t.Fatal(err)
	}
}

// alarmActive reports whether the cause of the certificate alarm of word
// is present as blue last looked: a cleared alarm keeps its state for the
// hour's gap, but not its cause.
func (p *portal) alarmActive(word string) bool {
	p.amu.Lock()
	defer p.amu.Unlock()
	return p.alarmStates[alarmCertificate+" "+word].state.active
}

// Proves SPEC §9: a wildcard's certificate that has failed three attempts in a row raises the certificate alarm for "*.<label>.<zone>", once, and again each day it lasts; when it recovers the alarm clears, and a later trouble raises it afresh; the machine's report carries the failures for the admin's check.
func TestWildcardAlarmOverTime(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink), fake: func(fc *fakeCerts) { fc.failing = true }})
	wild := wildSub(t, hiveBase)
	f.sendGrant(fixedEntry(hiveFixed, 8080))
	testutil.Eventually(t, within, "one failure", func() bool { return f.fake.attempts(wild).failures == 1 })
	f.fake.failAgain()
	f.fake.failAgain()
	p := f.blue.impl
	line := "portal-blue alarm: certificate " + hiveWild
	testutil.Eventually(t, within, "the alarm raised", func() bool { return sink.count(line) == 1 })

	// Once, then by the repetition rule: not within the day, and again after it.
	f.clock.Advance(23 * time.Hour)
	p.checkAlarms()
	if n := raised(f.log, alarmCertificate, hiveWild); n != 1 {
		t.Fatalf("raised %d times within a day; want 1", n)
	}
	f.clock.Advance(time.Hour)
	p.checkAlarms()
	testutil.Eventually(t, within, "raised again after a day", func() bool { return sink.count(line) == 2 })

	// The report says what the alarm is about, as the admin's check reads it.
	var wc grant.Certificate
	for _, c := range p.currentReport().Certificates {
		if c.Wildcard {
			wc = c
		}
	}
	if wc.Name != hiveBase || wc.Failures < certificateFailures {
		t.Fatalf("report's wildcard certificate %+v", wc)
	}

	// Recovery: the next attempt succeeds. The alarm clears, and trouble an
	// hour or more later raises it at once.
	f.fake.mu.Lock()
	f.fake.attempt(wild, true)
	f.fake.mu.Unlock()
	p.checkAlarms()
	if p.alarmActive(hiveWild) {
		t.Fatal("the alarm did not clear when the wildcard recovered")
	}
	f.clock.Advance(2 * time.Hour)
	for range certificateFailures {
		f.fake.failAgain()
	}
	p.checkAlarms()
	testutil.Eventually(t, within, "raised afresh", func() bool { return sink.count(line) == 3 })
}

// Proves SPEC §9: a wildcard whose certificate has less than two days left raises the certificate alarm for it, once, and renewing it clears the alarm.
func TestWildcardAlarmExpiring(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink), fake: func(fc *fakeCerts) { fc.life = 36 * time.Hour }})
	wild := wildSub(t, hiveBase)
	f.sendGrant(fixedEntry(hiveFixed, 8080))
	line := "portal-blue alarm: certificate " + hiveWild
	testutil.Eventually(t, within, "the alarm raised for the wildcard", func() bool { return sink.count(line) == 1 })
	p := f.blue.impl
	p.checkAlarms()
	if n := raised(f.log, alarmCertificate, hiveWild); n != 1 {
		t.Fatalf("raised %d times; want 1", n)
	}
	// Renewed: a certificate with a month left replaces it.
	c, err := f.ca.issueFor(hiveWild, p.keys.cert, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.fake.mu.Lock()
	f.fake.certs[wild] = c
	f.fake.mu.Unlock()
	p.checkAlarms()
	if p.alarmActive(hiveWild) {
		t.Fatal("the alarm did not clear when the wildcard's certificate was renewed")
	}
}
