package blue

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// The wildcard of the tests' grants (grantFor sets it to "hive" for a grant
// with a fixed or random entry), its certificate's identifier, and a fixed
// name under it.
const (
	hiveBase  = "hive.example.test"
	hiveWild  = "*." + hiveBase
	hiveFixed = "grafana." + hiveBase
)

func TestSubjectFromIdentifier(t *testing.T) {
	cases := []struct {
		id   string
		want certSubject
		ok   bool
	}{
		// Proves SPEC §5: a static name's certificate is the name's own.
		{"app.example.test", certSubject{name: mustName(t, "app.example.test")}, true},
		// Proves SPEC §5: a wildcard grant is served with one certificate, "*.<label>.<zone>", as the library names it.
		{hiveWild, certSubject{name: mustName(t, hiveBase), wildcard: true}, true},
		// Proves SPEC §5: no "*" but the wildcard's first label is a certificate's subject.
		{"*.*.example.test", certSubject{}, false},
		// Proves SPEC §5: no "*" but the wildcard's first label is a certificate's subject.
		{"a.*.example.test", certSubject{}, false},
		// Proves SPEC §5: no "*" but the wildcard's first label is a certificate's subject.
		{"*hive.example.test", certSubject{}, false},
		// Proves SPEC §5: no "*" but the wildcard's first label is a certificate's subject.
		{"*", certSubject{}, false},
		// Proves SPEC §5: no "*" but the wildcard's first label is a certificate's subject.
		{"*.", certSubject{}, false},
		// Proves SPEC §5: an identifier that is not a valid name is not a subject.
		{"", certSubject{}, false},
	}
	for _, c := range cases {
		got, ok := subjectFromIdentifier(c.id)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: got %+v %v; want %+v %v", c.id, got, ok, c.want, c.ok)
		}
		if ok && got.identifier() != c.id {
			t.Errorf("%q: identifier %q", c.id, got.identifier())
		}
	}
}

// Proves SPEC §5: a grant holding a wildcard keeps one certificate for it, from the moment it is granted, beside each static name's own; its fixed names have no certificate of their own; the wildcard certificate names "*.<label>.<zone>" alone, not the bare label.
func TestServedSubjects(t *testing.T) {
	admin := newAdmin(t)
	portal := newRedID(t).Public()
	env := grantFor(t, admin, portal, 1, []grant.Entry{
		static("app.example.test", grant.ModeOpen, 8080),
		static("secret.example.test", grant.ModeLink, 8081),
		fixedEntry(hiveFixed, 3000),
	}, nil)
	g, _, _, err := checkGrant(env, admin.Public(), portal, mustName(t, testTunnel), grant.Accepted{}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	got := servedSubjects(g)
	want := []certSubject{nameSub(t, "app.example.test"), nameSub(t, "secret.example.test"), wildSub(t, hiveBase)}
	if !slices.Equal(got, want) {
		t.Fatalf("subjects %v; want %v", got, want)
	}
	// A wildcard with no fixed name yet still has its certificate.
	env = grantFor(t, admin, portal, 2, []grant.Entry{static("app.example.test", grant.ModeOpen, 8080)},
		func(g *grant.Grant) { g.Wildcard = "hive" })
	g, _, _, err = checkGrant(env, admin.Public(), portal, mustName(t, testTunnel), grant.Accepted{}, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if got := servedSubjects(g); !slices.Equal(got, []certSubject{nameSub(t, "app.example.test"), wildSub(t, hiveBase)}) {
		t.Fatalf("subjects %v", got)
	}
}

func TestCertRoute(t *testing.T) {
	r := newMagicRig(t)
	cases := []struct {
		what  string
		names []string
		// wantDNS: the configuration whose challenge is DNS; wantALPN: the
		// one whose challenge is TLS-ALPN; neither: no configuration.
		wantDNS, wantALPN bool
	}{
		// Proves SPEC §5: a static name's certificate is renewed by its own challenge, TLS-ALPN.
		{"static name", []string{"app.example.test"}, false, true},
		// Proves SPEC §5: the wildcard's certificate is renewed by DNS, through red.
		{"wildcard", []string{hiveWild}, true, false},
		// Proves SPEC §5: a certificate naming both kinds has no challenge that could renew it, and is left alone.
		{"both kinds", []string{"app.example.test", hiveWild}, false, false},
		// Proves SPEC §5: a certificate naming both kinds has no challenge that could renew it, and is left alone.
		{"both kinds, wildcard first", []string{hiveWild, "app.example.test"}, false, false},
		// Proves SPEC §5: a certificate with no names is left alone.
		{"no names", nil, false, false},
	}
	for _, c := range cases {
		wild, ok := certRoute(c.names)
		if ok != (c.wantDNS || c.wantALPN) || (ok && wild != c.wantDNS) {
			t.Errorf("%s: certRoute %v %v", c.what, wild, ok)
		}
		cfg, err := r.m.configForCert(certmagic.Certificate{Names: c.names})
		switch {
		case c.wantDNS && (err != nil || cfg != r.m.dnsCfg):
			t.Errorf("%s: not the DNS configuration (%v)", c.what, err)
		case c.wantALPN && (err != nil || cfg != r.m.cfg):
			t.Errorf("%s: not the TLS-ALPN configuration (%v)", c.what, err)
		case !c.wantDNS && !c.wantALPN && (err == nil || cfg != nil):
			t.Errorf("%s: a configuration was chosen", c.what)
		}
	}
	// Proves SPEC §5: the DNS configuration's only challenge is DNS, solved through the tunnel; the other's is TLS-ALPN, with no DNS solver.
	dns := r.m.dnsCfg.Issuers[0].(*certmagic.ACMEIssuer)
	alpn := r.m.cfg.Issuers[0].(*certmagic.ACMEIssuer)
	if _, ok := dns.DNS01Solver.(challengeSolver); !ok || !dns.DisableTLSALPNChallenge || !dns.DisableHTTPChallenge {
		t.Fatalf("DNS issuer: solver %T, TLS-ALPN disabled %v", dns.DNS01Solver, dns.DisableTLSALPNChallenge)
	}
	if alpn.DNS01Solver != nil || alpn.DisableTLSALPNChallenge || !alpn.DisableHTTPChallenge {
		t.Fatalf("TLS-ALPN issuer: solver %T, TLS-ALPN disabled %v", alpn.DNS01Solver, alpn.DisableTLSALPNChallenge)
	}
	// Proves SPEC §5: one account and one storage serve both configurations.
	if dns.AccountKeyPEM != alpn.AccountKeyPEM || r.m.dnsCfg.Storage != r.m.cfg.Storage {
		t.Fatal("the two configurations do not share the account and the storage")
	}
}

// sendWildcardGrant puts in force a grant serving the static names ss and
// the fixed name hiveFixed under the wildcard "hive".
func (r *magicRig) sendWildcardGrant(ss ...string) {
	r.t.Helper()
	r.grant++
	es := []grant.Entry{fixedEntry(hiveFixed, 3000)}
	for _, s := range ss {
		es = append(es, static(s, grant.ModeOpen, 8080))
	}
	if !r.p.applyGrant(grantFor(r.t, r.admin, r.p.pub.Portal, r.grant, es, nil), r.m) {
		r.t.Fatal("grant not accepted")
	}
}

// holds reports whether the job of s holds a place among the first
// attempts.
func (r *magicRig) holds(s certSubject) bool {
	r.m.jobs.mu.Lock()
	defer r.m.jobs.mu.Unlock()
	j, ok := r.m.jobs.jobs[s]
	return ok && j.holds
}

// Proves SPEC §5: the wildcard's certificate is kept from its grant, its attempts are counted as a name's are, by the identifier the library gives it ("*.<label>.<zone>"); its first attempt holds one of the three places and frees it when it ends, so the next waiting starts; a success resets its failures; the report carries it, marked as the wildcard's; a grant without the wildcard stops keeping it.
func TestWildcardAttemptsCounted(t *testing.T) {
	r := newMagicRig(t)
	const a, b, z = "a.example.test", "b.example.test", "z.example.test"
	wild := wildSub(t, hiveBase)
	r.sendWildcardGrant(a, b, z)
	// In ascending order of name a, b and the wildcard (under
	// "hive.example.test") start; z waits its turn.
	r.waitStarts(a, 1)
	r.waitStarts(b, 1)
	r.waitStarts(hiveWild, 1)
	if _, waiting := r.job(z); !waiting {
		t.Fatal("z started with three in their first attempt")
	}
	if !r.m.jobs.kept(wild) {
		t.Fatal("the wildcard's certificate is not kept")
	}
	if !r.holds(wild) {
		t.Fatal("the wildcard's first attempt holds no place")
	}

	// The wildcard's first attempt fails: it is counted, and its place
	// goes to z.
	_ = r.m.onEvent(r.w.last(t, hiveWild), eventObtaining, map[string]any{"identifier": hiveWild})
	r.fail(r.w.last(t, hiveWild), hiveWild)
	if got := r.m.attempts(wild); got.failures != 1 || got.lastError != certErrUnreachable || got.last.IsZero() {
		t.Errorf("the wildcard's attempts are %+v; want one failure", got)
	}
	if r.holds(wild) {
		t.Error("the wildcard's place was not freed when its first attempt ended")
	}
	r.waitStarts(z, 1)
	if r.w.last(t, hiveWild).Err() != nil {
		t.Fatal("the wildcard's job ended when its first attempt failed")
	}
	rep := r.p.currentReport()
	var wc grant.Certificate
	for _, c := range rep.Certificates {
		if c.Wildcard {
			wc = c
		}
	}
	if wc.Name != hiveBase || !wc.Wildcard || wc.Failures != 1 || wc.LastError != certErrUnreachable || wc.LastAttempt == 0 {
		t.Fatalf("report's wildcard certificate %+v (all: %+v)", wc, rep.Certificates)
	}
	if !slices.IsSortedFunc(rep.Certificates, func(x, y grant.Certificate) int { return strings.Compare(x.Name, y.Name) }) {
		t.Fatalf("report's certificates out of order: %+v", rep.Certificates)
	}
	if _, err := rep.Marshal(); err != nil {
		t.Fatalf("a report with the wildcard's certificate breaks the report's rules: %v", err)
	}
	if o := r.p.overview(); o.Wildcard == nil || o.Wildcard.Name != hiveWild || o.Wildcard.Failures != 1 || o.Wildcard.LastError != certErrUnreachable {
		t.Fatalf("overview's wildcard %+v", o.Wildcard)
	}

	// Its second attempt succeeds: the count is reset.
	r.obtain(r.w.last(t, hiveWild), hiveWild)
	if got := r.m.attempts(wild); got.failures != 0 || got.lastError != "" {
		t.Fatalf("after a success the wildcard's attempts are %+v", got)
	}

	// A grant without the wildcard: it is no longer kept, and its job ends.
	job := r.w.last(t, hiveWild)
	r.sendGrant(a, b, z)
	if r.m.jobs.kept(wild) {
		t.Fatal("the wildcard's certificate is still kept")
	}
	testutil.Eventually(t, within, "the wildcard's job ended", func() bool { return job.Err() != nil })
	// An event for it now changes nothing.
	r.fail(context.Background(), hiveWild)
	if got := r.m.attempts(wild); got.failures != 0 {
		t.Fatalf("an event for a wildcard no longer kept was counted: %+v", got)
	}
}

// Proves SPEC §5: the alarm is raised for the wildcard's certificate when three attempts in a row have failed, as for a name's.
func TestWildcardAlarm(t *testing.T) {
	sink := newSink(false)
	f := startFixture(t, fixtureOpts{config: withAlarm(sink), fake: func(fc *fakeCerts) { fc.failing = true }})
	f.sendGrant(fixedEntry(hiveFixed, 8080))
	testutil.Eventually(t, within, "one failure", func() bool { return f.fake.attempts(wildSub(t, hiveBase)).failures == 1 })
	f.fake.failAgain()
	f.fake.failAgain()
	f.blue.impl.checkAlarms()
	// The failures also wake blue's own check, which may have judged the
	// alarm raised just before this call and not yet logged it: the line
	// is waited for, and exactly one is still required.
	testutil.Eventually(t, within, "the alarm logged", func() bool { return raised(f.log, alarmCertificate, hiveWild) >= 1 })
	if raised(f.log, alarmCertificate, hiveWild) != 1 {
		t.Fatalf("alarm not raised for the wildcard: %v", f.log.all())
	}
}

// solverFixture is blue with the fake certificate source and the test red,
// and a grant in force holding the wildcard "hive" with one fixed name.
func solverFixture(t *testing.T, wait time.Duration) *fixture {
	t.Helper()
	f := startFixture(t, fixtureOpts{config: func(c *Config) { c.ChallengeWait = wait }})
	f.sendGrant(fixedEntry(hiveFixed, 8080))
	f.waitServing(hiveFixed)
	return f
}

// hiveChallenge is a DNS challenge for the wildcard "hive" whose value
// (DNS01KeyAuthorization) is that of keyAuth.
func hiveChallenge(keyAuth string) acme.Challenge {
	return acme.Challenge{
		Type:             acme.ChallengeTypeDNS01,
		Identifier:       acme.Identifier{Type: "dns", Value: hiveBase},
		KeyAuthorization: keyAuth,
	}
}

// challengeMessages returns the messages of type typ blue has sent red on
// every tunnel.
func (f *fixture) challengeMessages(typ tunnel.MessageType) []tunnel.Message {
	f.rmu.Lock()
	defer f.rmu.Unlock()
	var out []tunnel.Message
	for _, m := range f.messages {
		if m.Type == typ {
			out = append(out, m)
		}
	}
	return out
}

// waitChallenge waits until blue has sent n messages of type typ and
// returns the last.
func (f *fixture) waitChallenge(typ tunnel.MessageType, n int) tunnel.Message {
	f.t.Helper()
	testutil.Eventually(f.t, within, string(typ)+" sent", func() bool { return len(f.challengeMessages(typ)) >= n })
	ms := f.challengeMessages(typ)
	return ms[n-1]
}

// served sends red's challenge-served for value.
func (f *fixture) served(value string) {
	f.t.Helper()
	if err := f.red.Send(ctxWithin(f.t.(*testing.T)), tunnel.Message{Type: tunnel.TypeChallengeServed, Value: value}); err != nil {
		f.t.Fatalf("send challenge-served: %v", err)
	}
}

// present runs the solver's Present for chal in a goroutine and returns the
// channel that gets its result.
func present(f *fixture, chal acme.Challenge) <-chan error {
	done := make(chan error, 1)
	go func() { done <- challengeSolver{p: f.blue.impl}.Present(context.Background(), chal) }()
	return done
}

// syncControl makes sure blue has handled every control message red sent
// before it: it sends the grant in force again with a new serial, which blue
// takes in order, and waits until it is in force.
func (f *fixture) syncControl() {
	f.t.Helper()
	f.sendGrant(fixedEntry(hiveFixed, 8080))
	want := f.serial
	testutil.Eventually(f.t, within, "the grant sent after the message in force", func() bool {
		g := f.blue.Overview().Grant
		return g != nil && g.Serial == want
	})
}

func stillWaiting(done <-chan error) bool {
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// Proves SPEC §8: Present sends the value, 43 characters and nothing else, up the tunnel as challenge, and returns only once red's challenge-served for that value arrives: the authority is asked to look only after red confirmed.
func TestSolverWaitsForConfirmation(t *testing.T) {
	f := solverFixture(t, time.Hour)
	chal := hiveChallenge("token.thumbprint")
	value := chal.DNS01KeyAuthorization()
	done := present(f, chal)
	m := f.waitChallenge(tunnel.TypeChallenge, 1)
	if m.Value != value || len(m.Value) != tunnel.ValueLength || m.Envelope != nil || m.Formats != nil {
		t.Fatalf("challenge message %+v", m)
	}
	f.syncControl()
	if !stillWaiting(done) {
		t.Fatal("Present returned before red confirmed")
	}
	f.served(value)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Present: %v", err)
		}
	case <-time.After(within):
		t.Fatal("Present did not return after red confirmed")
	}
	if f.log.count("challenge confirmed by red") != 1 {
		t.Fatal("the confirmation was not logged")
	}
	for _, l := range f.log.all() {
		if strings.Contains(l, value) {
			t.Fatalf("the value was logged: %s", l)
		}
	}
}

// Proves SPEC §8: a confirmation for another value does not end the wait; with no confirmation for its own, the attempt fails at the limit, measured on blue's steady clock.
func TestSolverIgnoresOtherValue(t *testing.T) {
	const limit = time.Hour // far beyond the test's own time: only the test's clock reaches it
	f := solverFixture(t, limit)
	chal := hiveChallenge("token.thumbprint")
	done := present(f, chal)
	f.waitChallenge(tunnel.TypeChallenge, 1)
	f.served(hiveChallenge("another.value").DNS01KeyAuthorization())
	f.syncControl()
	if !stillWaiting(done) {
		t.Fatalf("Present returned on another value's confirmation: %v", <-done)
	}
	f.clock.Advance(limit)
	select {
	case err := <-done:
		if !errors.Is(err, errChallengeNotServed) {
			t.Fatalf("Present: %v; want %v", err, errChallengeNotServed)
		}
	case <-time.After(within):
		t.Fatal("Present did not fail at the limit")
	}
}

// Proves SPEC §8: with no confirmation the attempt fails at the limit, ten seconds unless configured otherwise, on blue's steady clock and not before.
func TestSolverFailsAtLimit(t *testing.T) {
	if got := (Config{}).certTimes().challengeWait; got != 10*time.Second {
		t.Fatalf("default wait %v; want ten seconds", got)
	}
	const limit = time.Hour
	f := solverFixture(t, limit)
	done := present(f, hiveChallenge("token.thumbprint"))
	f.waitChallenge(tunnel.TypeChallenge, 1)
	f.clock.Advance(limit - time.Second)
	f.syncControl()
	if !stillWaiting(done) {
		t.Fatalf("Present returned before the limit: %v", <-done)
	}
	f.clock.Advance(time.Second)
	select {
	case err := <-done:
		if !errors.Is(err, errChallengeNotServed) {
			t.Fatalf("Present: %v; want %v", err, errChallengeNotServed)
		}
	case <-time.After(within):
		t.Fatal("Present did not fail at the limit")
	}
	if f.log.count("challenge not confirmed by red in time") != 1 {
		t.Fatal("the failure was not logged")
	}
}

// Proves SPEC §8: with no tunnel up Present fails at once and sends nothing; a tunnel lost while it waits fails it at once, without waiting for the limit, and the library's retry takes over.
func TestSolverTunnelDown(t *testing.T) {
	f := solverFixture(t, time.Hour)
	done := present(f, hiveChallenge("token.thumbprint"))
	f.waitChallenge(tunnel.TypeChallenge, 1)
	f.red.Close()
	select {
	case err := <-done:
		if !errors.Is(err, errChallengeTunnelEnded) {
			t.Fatalf("Present: %v; want %v", err, errChallengeTunnelEnded)
		}
	case <-time.After(within):
		t.Fatal("Present did not fail when the tunnel ended")
	}

	// A blue whose tunnel never comes up.
	g := startFixture(t, fixtureOpts{noTunnel: true, failDials: 1 << 30})
	err := challengeSolver{p: g.blue.impl}.Present(context.Background(), hiveChallenge("token.thumbprint"))
	// It holds no grant either; give it the one in force elsewhere, as one
	// kept from before a restart would be.
	if !errors.Is(err, errChallengeNotGranted) {
		t.Fatalf("Present without a grant: %v", err)
	}
	g.blue.impl.grant.Store(f.blue.impl.inForce())
	start := time.Now()
	err = challengeSolver{p: g.blue.impl}.Present(context.Background(), hiveChallenge("token.thumbprint"))
	if !errors.Is(err, errChallengeNoTunnel) || time.Since(start) > within/2 {
		t.Fatalf("Present with no tunnel: %v after %v", err, time.Since(start))
	}
}

// Proves SPEC §8: Present refuses a challenge for a wildcard the grant in force does not hold, and sends nothing.
func TestSolverOtherWildcard(t *testing.T) {
	f := solverFixture(t, time.Hour)
	chal := hiveChallenge("token.thumbprint")
	chal.Identifier.Value = "other.example.test"
	if err := (challengeSolver{p: f.blue.impl}).Present(context.Background(), chal); !errors.Is(err, errChallengeNotGranted) {
		t.Fatalf("Present: %v", err)
	}
	f.syncControl()
	if n := len(f.challengeMessages(tunnel.TypeChallenge)); n != 0 {
		t.Fatalf("%d challenges sent", n)
	}
}

// Proves SPEC §8: CleanUp sends challenge-withdraw with the same value, even when the order's context has ended.
func TestSolverCleanUpWithdraws(t *testing.T) {
	f := solverFixture(t, time.Hour)
	chal := hiveChallenge("token.thumbprint")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := (challengeSolver{p: f.blue.impl}).CleanUp(ctx, chal); err != nil {
		t.Fatal(err)
	}
	m := f.waitChallenge(tunnel.TypeChallengeWithdraw, 1)
	if m.Value != chal.DNS01KeyAuthorization() {
		t.Fatal("withdrew another value")
	}
}
