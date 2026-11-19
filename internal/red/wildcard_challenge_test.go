package red

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

const wildcardChallengeName = "_acme-challenge.w." + zone + "."

// challengeValue returns the i'th test value: 43 characters of the base64url
// alphabet.
func challengeValue(i int) string { return fmt.Sprintf("%043d", i) }

// wildcardFixture is red with a DNS listener on a loopback port the system
// picks, and a clock a test moves.
type wildcardFixture struct {
	*fixture
	clock *testutil.Clock
}

func newWildcardFixture(t *testing.T, more ...func(*Config)) *wildcardFixture {
	t.Helper()
	clk := testutil.NewClock(time.Unix(1_800_000_000, 0))
	f := newFixture(t, fixtureOpts{config: func(c *Config) {
		c.DNSAddr = "127.0.0.1:0"
		c.Clock = clk
		for _, m := range more {
			m(c)
		}
	}})
	return &wildcardFixture{fixture: f, clock: clk}
}

// nextOf returns blue's next control message of type typ, skipping the
// statements and grants red sends.
func (b *blue) nextOf(t testing.TB, typ tunnel.MessageType) tunnel.Message {
	t.Helper()
	for {
		m := b.next(t)
		if m.Type == typ {
			return m
		}
		if m.Type != tunnel.TypeGrant && m.Type != tunnel.TypeStatement {
			t.Fatalf("unexpected control message %s", m.Type)
		}
	}
}

func (b *blue) send(t testing.TB, typ tunnel.MessageType, value string) {
	t.Helper()
	if err := b.b.Send(t.Context(), tunnel.Message{Type: typ, Value: value}); err != nil {
		t.Fatal(err)
	}
}

// ask puts one question to red's DNS listener over network.
func (f *wildcardFixture) ask(t testing.TB, network, name string, qtype uint16) *dns.Msg {
	t.Helper()
	testutil.Eventually(t, within, "red's DNS listener open", func() bool { return f.r.DNSAddr() != "" })
	addr := f.r.DNSAddr()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	in, _, err := (&dns.Client{Net: network, Timeout: within}).Exchange(q, addr)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// values returns the values red now answers a TXT question at the wildcard's
// challenge name with, sorted.
func (f *wildcardFixture) values(t testing.TB) []string {
	t.Helper()
	in := f.ask(t, "udp", wildcardChallengeName, dns.TypeTXT)
	if in.Rcode != dns.RcodeSuccess {
		t.Fatalf("code %s", dns.RcodeToString[in.Rcode])
	}
	var out []string
	for _, rr := range in.Answer {
		out = append(out, rr.(*dns.TXT).Txt...)
	}
	slices.Sort(out)
	return out
}

// holder loads a grant with the wildcard "w" for a new machine and a grant
// without one for another, serves, and connects the holder.
func (f *wildcardFixture) holder(t *testing.T) (holder, plain *testPortal, hb *blue) {
	t.Helper()
	holder, plain = newPortal(t, "holder"), newPortal(t, "plain")
	f.load(f.goodStatement(1), f.grantFor(holder, 1, "a.w."+zone), f.grantFor(plain, 1, "static."+zone))
	f.serve()
	// The listener may be opened at a later try, if the port the system gave
	// for UDP was in use for TCP.
	testutil.Eventually(t, within, "the DNS listener open", func() bool { return f.r.DNSAddr() != "" })
	return holder, plain, f.mustBlue(holder, nil)
}

// Proves SPEC §8: red takes a challenge value from the machine whose grant holds a wildcard, answers TXT questions at the wildcard's challenge name with it over UDP and over TCP, answers with nothing else, and tells the machine it is served; its counts move.
func TestChallengeServed(t *testing.T) {
	f := newWildcardFixture(t)
	_, _, hb := f.holder(t)
	if got := f.values(t); len(got) != 0 {
		t.Fatalf("before any value: %q", got)
	}
	hb.send(t, tunnel.TypeChallenge, challengeValue(1))
	if m := hb.nextOf(t, tunnel.TypeChallengeServed); m.Value != challengeValue(1) {
		t.Fatalf("served %q", m.Value)
	}
	for _, network := range []string{"udp", "tcp"} {
		in := f.ask(t, network, "_ACME-challenge.W."+zone+".", dns.TypeTXT)
		if in.Rcode != dns.RcodeSuccess || len(in.Answer) != 1 || in.Answer[0].(*dns.TXT).Txt[0] != challengeValue(1) {
			t.Fatalf("%s: %v", network, in)
		}
		if in.Answer[0].Header().Name != "_ACME-challenge.W."+zone+"." || in.Answer[0].Header().Ttl != 1 {
			t.Fatalf("%s: header %v", network, in.Answer[0].Header())
		}
		if in.RecursionAvailable {
			t.Fatalf("%s: recursion offered", network)
		}
	}
	before := f.r.DNSCounts()
	for _, network := range []string{"udp", "tcp"} {
		for _, name := range []string{"w." + zone + ".", "a.w." + zone + ".", "x." + wildcardChallengeName, "_acme-challenge.a.w." + zone + "."} {
			if in := f.ask(t, network, name, dns.TypeTXT); in.Rcode != dns.RcodeRefused || len(in.Answer) != 0 {
				t.Fatalf("%s %s: %v", network, name, in)
			}
		}
		if in := f.ask(t, network, wildcardChallengeName, dns.TypeA); in.Rcode != dns.RcodeSuccess || len(in.Answer) != 0 {
			t.Fatalf("%s A: %v", network, in)
		}
		// Proves SPEC §8: a TXT question at the challenge name of a label nobody holds gets no value, not even the holder's.
		if in := f.ask(t, network, "_acme-challenge.other."+zone+".", dns.TypeTXT); in.Rcode != dns.RcodeSuccess || len(in.Answer) != 0 || len(in.Ns) != 1 {
			t.Fatalf("%s TXT at another label: %v", network, in)
		}
	}
	after := f.r.DNSCounts()
	if after.Refused-before.Refused != 8 || after.Answered-before.Answered != 4 || before.Answered != 3 {
		t.Fatalf("counts moved from %+v to %+v", before, after)
	}
}

// Proves SPEC §8: a challenge from a machine whose grant holds no wildcard closes its tunnel, and nothing is served for it.
func TestChallengeFromPortalWithoutWildcard(t *testing.T) {
	f := newWildcardFixture(t)
	holder, plain, _ := f.holder(t)
	pb := f.mustBlue(plain, nil)
	pb.send(t, tunnel.TypeChallenge, challengeValue(9))
	testutil.Eventually(t, within, "the plain machine's tunnel closed", func() bool { return !f.r.Connected(plain.pub) })
	if got := f.values(t); len(got) != 0 {
		t.Fatalf("served %q", got)
	}
	if !f.r.Connected(holder.pub) {
		t.Fatal("the holder lost its tunnel")
	}
}

// Proves SPEC §8: a withdrawn value is no longer answered with, and one not held is ignored.
func TestChallengeWithdrawn(t *testing.T) {
	f := newWildcardFixture(t)
	_, _, hb := f.holder(t)
	hb.send(t, tunnel.TypeChallenge, challengeValue(1))
	hb.nextOf(t, tunnel.TypeChallengeServed)
	hb.send(t, tunnel.TypeChallenge, challengeValue(2))
	hb.nextOf(t, tunnel.TypeChallengeServed)
	hb.send(t, tunnel.TypeChallengeWithdraw, challengeValue(7))
	hb.send(t, tunnel.TypeChallengeWithdraw, challengeValue(1))
	testutil.Eventually(t, within, "value 1 withdrawn", func() bool {
		return slices.Equal(f.values(t), []string{challengeValue(2)})
	})
}

// Proves SPEC §8: red stops answering with a machine's values when its tunnel ends.
func TestChallengeEndsWithTunnel(t *testing.T) {
	f := newWildcardFixture(t)
	holder, _, hb := f.holder(t)
	hb.send(t, tunnel.TypeChallenge, challengeValue(1))
	hb.nextOf(t, tunnel.TypeChallengeServed)
	hb.close()
	testutil.Eventually(t, within, "tunnel ended", func() bool { return !f.r.Connected(holder.pub) })
	if got := f.values(t); len(got) != 0 {
		t.Fatalf("still served %q", got)
	}
	// A new tunnel from the same machine starts with nothing.
	hb2 := f.mustBlue(holder, nil)
	_ = hb2
	if got := f.values(t); len(got) != 0 {
		t.Fatalf("a new tunnel inherited %q", got)
	}
}

// Proves SPEC §8: red stops answering with a machine's values when its grant no longer holds the wildcard, and does not answer with them if a later grant holds it again; with no wildcard left in the file the listener stays open, on the same address, and still answers the challenge name's delegation.
func TestChallengeEndsWithWildcard(t *testing.T) {
	f := newWildcardFixture(t)
	holder, plain, hb := f.holder(t)
	hb.send(t, tunnel.TypeChallenge, challengeValue(1))
	hb.nextOf(t, tunnel.TypeChallengeServed)
	addr := f.r.DNSAddr()
	f.load(f.goodStatement(1), f.grantFor(holder, 2, "static2."+zone), f.grantFor(plain, 1, "static."+zone))
	if got := f.r.DNSAddr(); got != addr {
		t.Fatalf("the listener moved from %q to %q when the last wildcard left", addr, got)
	}
	if got := f.values(t); len(got) != 0 {
		t.Fatalf("a value served with no wildcard granted: %q", got)
	}
	if in := f.ask(t, "udp", wildcardChallengeName, dns.TypeNS); in.Rcode != dns.RcodeSuccess || len(in.Answer) != 1 {
		t.Fatalf("NS with no wildcard granted: %v", in)
	}
	f.load(f.goodStatement(1), f.grantFor(holder, 3, "a.w."+zone), f.grantFor(plain, 1, "static."+zone))
	if got := f.r.DNSAddr(); got != addr {
		t.Fatalf("the listener moved from %q to %q", addr, got)
	}
	if !f.r.Connected(holder.pub) {
		t.Fatal("the holder lost its tunnel")
	}
	if got := f.values(t); len(got) != 0 {
		t.Fatalf("a value came back: %q", got)
	}
}

// Proves SPEC §8: with two wildcards held by two machines, a TXT question at each challenge name gets exactly its holder's values, never the other's, and one at a label nobody holds gets none.
func TestChallengeValuesOnlyFromHolder(t *testing.T) {
	f := newWildcardFixture(t)
	hw, hv := newPortal(t, "holder-w"), newPortal(t, "holder-v")
	f.load(f.goodStatement(1), f.grantFor(hw, 1, "a.w."+zone), f.grantFor(hv, 1, "a.v."+zone))
	f.serve()
	bw, bv := f.mustBlue(hw, nil), f.mustBlue(hv, nil)
	bw.send(t, tunnel.TypeChallenge, challengeValue(1))
	bw.nextOf(t, tunnel.TypeChallengeServed)
	bv.send(t, tunnel.TypeChallenge, challengeValue(2))
	bv.nextOf(t, tunnel.TypeChallengeServed)
	txt := func(name string) []string {
		in := f.ask(t, "udp", name, dns.TypeTXT)
		if in.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s: %s", name, dns.RcodeToString[in.Rcode])
		}
		var out []string
		for _, rr := range in.Answer {
			out = append(out, rr.(*dns.TXT).Txt...)
		}
		return out
	}
	if got := txt(wildcardChallengeName); !slices.Equal(got, []string{challengeValue(1)}) {
		t.Fatalf("at w: %q", got)
	}
	if got := txt("_acme-challenge.V." + zone + "."); !slices.Equal(got, []string{challengeValue(2)}) {
		t.Fatalf("at v: %q", got)
	}
	if got := txt("_acme-challenge.u." + zone + "."); len(got) != 0 {
		t.Fatalf("at a label nobody holds: %q", got)
	}
}

// Proves SPEC §8: red keeps a value for ten minutes by the clock it is given, and no longer.
func TestChallengeLife(t *testing.T) {
	f := newWildcardFixture(t)
	_, _, hb := f.holder(t)
	hb.send(t, tunnel.TypeChallenge, challengeValue(1))
	hb.nextOf(t, tunnel.TypeChallengeServed)
	f.clock.Advance(5 * time.Minute)
	hb.send(t, tunnel.TypeChallenge, challengeValue(2))
	hb.nextOf(t, tunnel.TypeChallengeServed)
	f.clock.Advance(10*time.Minute - 5*time.Minute - time.Second)
	if got := f.values(t); !slices.Equal(got, []string{challengeValue(1), challengeValue(2)}) {
		t.Fatalf("a second before ten minutes: %q", got)
	}
	f.clock.Advance(time.Second)
	if got := f.values(t); !slices.Equal(got, []string{challengeValue(2)}) {
		t.Fatalf("at ten minutes: %q", got)
	}
	f.clock.Advance(5 * time.Minute)
	if got := f.values(t); len(got) != 0 {
		t.Fatalf("at fifteen minutes: %q", got)
	}
}

// Proves SPEC §8: red holds at most four values for a wildcard at once; a fifth is neither served nor confirmed, and costs the machine nothing else: its tunnel stays up. A value held is confirmed again when sent again.
func TestChallengeFifthValueNotTaken(t *testing.T) {
	f := newWildcardFixture(t)
	holder, _, hb := f.holder(t)
	for i := 1; i <= 4; i++ {
		hb.send(t, tunnel.TypeChallenge, challengeValue(i))
		if m := hb.nextOf(t, tunnel.TypeChallengeServed); m.Value != challengeValue(i) {
			t.Fatalf("served %q", m.Value)
		}
	}
	hb.send(t, tunnel.TypeChallenge, challengeValue(5))
	// Messages arrive in order: the next served is for 1, so none came for 5.
	hb.send(t, tunnel.TypeChallenge, challengeValue(1))
	if m := hb.nextOf(t, tunnel.TypeChallengeServed); m.Value != challengeValue(1) {
		t.Fatalf("served %q after the fifth", m.Value)
	}
	want := []string{challengeValue(1), challengeValue(2), challengeValue(3), challengeValue(4)}
	if got := f.values(t); !slices.Equal(got, want) {
		t.Fatalf("held %q", got)
	}
	if !f.r.Connected(holder.pub) {
		t.Fatal("the tunnel closed")
	}
	// Withdrawing one makes room for the fifth.
	hb.send(t, tunnel.TypeChallengeWithdraw, challengeValue(2))
	hb.send(t, tunnel.TypeChallenge, challengeValue(5))
	if m := hb.nextOf(t, tunnel.TypeChallengeServed); m.Value != challengeValue(5) {
		t.Fatalf("served %q", m.Value)
	}
}

// Proves SPEC §8 ("A compromised machine"): values beyond the four held are logged at most once a second for the tunnel, with the count of those not logged, so that a machine cannot flood red's log with them.
func TestChallengeValuesNotTakenLogGated(t *testing.T) {
	f := newWildcardFixture(t)
	_, _, hb := f.holder(t)
	for i := 1; i <= 4; i++ {
		hb.send(t, tunnel.TypeChallenge, challengeValue(i))
		hb.nextOf(t, tunnel.TypeChallengeServed)
	}
	// sync waits until red has handled every message sent before it: a
	// held value is confirmed again, in order.
	sync := func() {
		hb.send(t, tunnel.TypeChallenge, challengeValue(1))
		if m := hb.nextOf(t, tunnel.TypeChallengeServed); m.Value != challengeValue(1) {
			t.Fatalf("served %q", m.Value)
		}
	}
	const line = "challenge value not taken"
	for i := 5; i < 15; i++ {
		hb.send(t, tunnel.TypeChallenge, challengeValue(i))
	}
	sync()
	if n := strings.Count(f.log.String(), line); n != 1 {
		t.Fatalf("%d lines logged for ten values within a second", n)
	}
	f.clock.Advance(time.Second)
	hb.send(t, tunnel.TypeChallenge, challengeValue(15))
	sync()
	if n := strings.Count(f.log.String(), line); n != 2 || !strings.Contains(f.log.String(), "not_logged=9") {
		t.Fatalf("%d lines logged a second later:\n%s", n, f.log.String())
	}
}

// Proves SPEC §8: red given a DNS address listens while it serves, whether or not its file holds a wildcard, not before Serve and not after it ends; with no wildcard granted it answers the NS question at the challenge name of any label under its zone, over UDP and TCP, and a TXT question there with no value.
func TestDNSListensWhileServing(t *testing.T) {
	f := newWildcardFixture(t)
	plain := newPortal(t, "plain")
	f.load(f.goodStatement(1), f.grantFor(plain, 1, "static."+zone))
	if f.r.DNSAddr() != "" {
		t.Fatal("listening before Serve")
	}
	f.serve()
	testutil.Eventually(t, within, "the listener open with no wildcard", func() bool { return f.r.DNSAddr() != "" })
	addr := f.r.DNSAddr()
	for _, network := range []string{"udp", "tcp"} {
		for _, name := range []string{"_acme-challenge.anything." + zone + ".", "_ACME-Challenge.Other-One." + strings.ToUpper(zone) + "."} {
			in := f.ask(t, network, name, dns.TypeNS)
			if in.Rcode != dns.RcodeSuccess || !in.Authoritative || len(in.Answer) != 1 {
				t.Fatalf("%s NS %s: %v", network, name, in)
			}
			if ns, ok := in.Answer[0].(*dns.NS); !ok || ns.Ns != nsServer || ns.Hdr.Name != name {
				t.Fatalf("%s NS %s: %v", network, name, in.Answer[0])
			}
			in = f.ask(t, network, name, dns.TypeTXT)
			if in.Rcode != dns.RcodeSuccess || len(in.Answer) != 0 || len(in.Ns) != 1 {
				t.Fatalf("%s TXT %s: %v", network, name, in)
			}
		}
		for _, name := range []string{zone + ".", nsServer, "_acme-challenge.a.b." + zone + ".", "_acme-challenge.anything.example.org."} {
			if in := f.ask(t, network, name, dns.TypeNS); in.Rcode != dns.RcodeRefused || len(in.Answer)+len(in.Ns) != 0 {
				t.Fatalf("%s NS %s: %v", network, name, in)
			}
		}
	}
	holder := newPortal(t, "holder")
	f.load(f.goodStatement(1), f.grantFor(holder, 1, "a.w."+zone), f.grantFor(plain, 1, "static."+zone))
	if got := f.r.DNSAddr(); got != addr {
		t.Fatalf("the listener moved from %q to %q when a wildcard came", addr, got)
	}
	f.stop()
	if f.r.DNSAddr() != "" {
		t.Fatal("still listening after Serve ended")
	}
	q := new(dns.Msg)
	q.SetQuestion(wildcardChallengeName, dns.TypeTXT)
	if _, _, err := (&dns.Client{Net: "tcp", Timeout: time.Second}).Exchange(q, addr); err == nil {
		t.Fatal("the closed listener answered")
	}
}

// Proves SPEC §8: with no address in the configuration red opens no DNS listener, whatever its grants hold, and says once that its wildcards cannot get certificates.
func TestNoDNSAddressNoListener(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	holder := newPortal(t, "holder")
	f.load(f.goodStatement(1), f.grantFor(holder, 1, "a.w."+zone))
	f.serve()
	if f.r.DNSAddr() != "" {
		t.Fatal("a listener without an address")
	}
	const line = "no DNS address given, so wildcards cannot get certificates"
	// Serve counts itself as serving, and says the line, on its own
	// goroutine: the line is waited for before the second file is loaded,
	// which must then add no second one.
	testutil.Eventually(t, within, "the line logged", func() bool { return strings.Count(f.log.String(), line) >= 1 })
	f.load(f.goodStatement(2), f.grantFor(holder, 2, "b.w."+zone))
	if n := strings.Count(f.log.String(), line); n != 1 {
		t.Fatalf("the line is logged %d times:\n%s", n, f.log.String())
	}
}

// Proves SPEC §8: with no address and no wildcard, red says nothing of DNS.
func TestNoDNSAddressNoWildcardSilent(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	plain := newPortal(t, "plain")
	f.load(f.goodStatement(1), f.grantFor(plain, 1, "static."+zone))
	f.serve()
	if f.r.DNSAddr() != "" {
		t.Fatal("a listener without an address")
	}
	if strings.Contains(f.log.String(), "DNS") {
		t.Fatalf("logged:\n%s", f.log.String())
	}
}

// blockedDNSAddr returns a loopback address whose UDP and TCP ports other
// sockets hold, so that red cannot open its DNS listener there, and a
// function that lets both go. The TCP port is held too: a UDP port the
// system chose is not kept from TCP, and a loopback connection of this or
// another test that took it as its own port would keep red's listener from
// opening for as long as it lasted.
func blockedDNSAddr(t *testing.T) (addr string, free func()) {
	t.Helper()
	for range 20 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			_ = pc.Close()
			continue
		}
		free := func() { _ = pc.Close(); _ = ln.Close() }
		t.Cleanup(free)
		return pc.LocalAddr().String(), free
	}
	t.Fatal("no loopback port free for both UDP and TCP")
	return "", nil
}

// Proves SPEC §8: a DNS listener that cannot be opened when red starts to serve, its address in use for a moment, is tried again while red serves, and opens on that address once it is free; red logs the failure once and the opening when it comes.
func TestDNSListenerTriedAgain(t *testing.T) {
	addr, free := blockedDNSAddr(t)
	f := newWildcardFixture(t, func(c *Config) { c.DNSAddr = addr })
	holder := newPortal(t, "holder")
	f.load(f.goodStatement(1), f.grantFor(holder, 1, "a.w."+zone))
	f.serve()
	const failed, opened = "the DNS listener could not be opened", "DNS listener open"
	testutil.Eventually(t, within, "the failure logged", func() bool { return strings.Contains(f.log.String(), failed) })
	if f.r.DNSAddr() != "" {
		t.Fatal("a listener on an address in use")
	}
	free()
	testutil.Eventually(t, within, "the listener open at last", func() bool { return f.r.DNSAddr() == addr })
	if in := f.ask(t, "udp", wildcardChallengeName, dns.TypeNS); in.Rcode != dns.RcodeSuccess || len(in.Answer) != 1 {
		t.Fatalf("NS: %v", in)
	}
	if log := f.log.String(); strings.Count(log, failed) != 1 || strings.Count(log, opened) != 1 {
		t.Fatalf("logged:\n%s", log)
	}
	if err := f.stop(); err != nil {
		t.Fatal(err)
	}
	if f.r.DNSAddr() != "" {
		t.Fatal("still listening after Serve ended")
	}
}

// Proves SPEC §8: when red stops serving while it is trying again to open its DNS listener, the trying ends with Serve, and nothing is opened after.
func TestDNSListenerTryingEndsWithServe(t *testing.T) {
	addr, free := blockedDNSAddr(t)
	f := newWildcardFixture(t, func(c *Config) { c.DNSAddr = addr })
	holder := newPortal(t, "holder")
	f.load(f.goodStatement(1), f.grantFor(holder, 1, "a.w."+zone))
	f.serve()
	testutil.Eventually(t, within, "the trying begun", func() bool {
		f.r.impl.dnsMu.Lock()
		defer f.r.impl.dnsMu.Unlock()
		return f.r.impl.dnsRetryStop != nil
	})
	if err := f.stop(); err != nil {
		t.Fatal(err)
	}
	// Serve waited for the trying to end before it returned.
	f.r.impl.dnsMu.Lock()
	stop := f.r.impl.dnsRetryStop
	f.r.impl.dnsMu.Unlock()
	free()
	if stop != nil || f.r.DNSAddr() != "" {
		t.Fatal("the trying outlived Serve")
	}
}

// Proves SPEC §8: a challenge value is served only at the wildcard it was taken for: when a pushed file moves a machine's grant from one wildcard label to another while the machine holds values, they are served at neither label.
func TestChallengeValuesFollowTheLabel(t *testing.T) {
	f := newWildcardFixture(t)
	holder, plain, hb := f.holder(t)
	hb.send(t, tunnel.TypeChallenge, challengeValue(1))
	hb.nextOf(t, tunnel.TypeChallengeServed)
	if got := f.values(t); !slices.Equal(got, []string{challengeValue(1)}) {
		t.Fatalf("at w before: %q", got)
	}
	// The same machine, the same tunnel, now granted the wildcard "v".
	f.load(f.goodStatement(1), f.grantFor(holder, 2, "a.v."+zone), f.grantFor(plain, 1, "static."+zone))
	if !f.r.Connected(holder.pub) {
		t.Fatal("the holder lost its tunnel")
	}
	for _, name := range []string{wildcardChallengeName, "_acme-challenge.v." + zone + "."} {
		f.clock.Advance(time.Second)
		if in := f.ask(t, "udp", name, dns.TypeTXT); in.Rcode != dns.RcodeSuccess || len(in.Answer) != 0 {
			t.Fatalf("%s after the label moved: %v", name, in)
		}
	}
}
