package red

// The DNS listener against forged floods (SPEC §8, "The responder's
// limits"): an asker's own questions are answered whatever is forged in its
// name, the bytes red can be made to reflect are bounded for each victim and
// in all, and a question red refuses costs it nothing of its state. Each
// runs on red's test clock: a minute of floods takes milliseconds.

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/dnsanswer"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// floodResponder is a responder with red's default limits, holding one
// value for the wildcard "w"; reads counts how often it read what is held.
func floodResponder(reads *int) (*dnsResponder, *testutil.Clock) {
	clk := testutil.NewClock(time.Unix(1_800_000_000, 0))
	lim, err := dnsLimitsOf(Config{})
	if err != nil {
		panic(err)
	}
	return &dnsResponder{
		values: func(name string) []string {
			if reads != nil {
				*reads++
			}
			if name == wildcardChallengeName {
				return []string{challengeValue(1)}
			}
			return nil
		},
		nameServer: nsServer,
		udpRate:    newHeldRateTable(lim.rate, lim.rateSources),
		tcpRate:    newRateTable(lim.rate, lim.rateSources),
		budget:     newAnswerBudget(lim.answerBudget),
		clock:      clk,
		counts:     &dnsCounts{},
	}, clk
}

// fullAnswer reports whether reply is an answer, not truncated, with the
// challenge value.
func fullAnswer(t testing.TB, reply []byte) bool {
	t.Helper()
	if reply == nil {
		return false
	}
	m := new(dns.Msg)
	if err := m.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	return !m.Truncated && len(m.Answer) == 1
}

// Proves SPEC §8: forged UDP in an asker's name, at any rate, never keeps the asker from its answer: its UDP question is answered or truncated, never left silent, and its TCP question after a truncated answer is counted apart from UDP and answered.
//
// The forger knows the address of a certificate authority's validator (it
// learns it by ordering a certificate for a name of its own) and fills that
// address's UDP second. The validator asks once a second, at a varying
// moment, for a minute, and retries over TCP when truncated.
func TestDNSForgedUDPKeepsTCP(t *testing.T) {
	for _, rate := range []int{10, 20, 25, 40, 50, 100, 200, 1000} {
		tries, ok := forgedAgainstValidator(t, rate)
		t.Logf("forged %4d/s: validator answered %d of %d (UDP, then TCP after truncation)", rate, ok, tries)
		if ok != tries {
			t.Errorf("forged UDP at %d/s in the validator's name left %d of its %d questions unanswered", rate, tries-ok, tries)
		}
	}
}

// forgedAgainstValidator runs 60 seconds, on the test clock, of forged UDP
// at attackRate a second in the validator's name, while the validator asks
// once a second at a varying moment and retries over TCP when truncated. It
// returns how many it asked and how many were answered.
func forgedAgainstValidator(t *testing.T, attackRate int) (tries, ok int) {
	r, clk := floodResponder(nil)
	validator := netip.MustParsePrefix("192.0.2.53/32")
	q := rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT)
	const seconds, step = 60, time.Millisecond
	next, seed := time.Duration(0), uint32(7)
	period := time.Second / time.Duration(attackRate)
	for now := time.Duration(0); now < seconds*time.Second; now += step {
		if now%period == 0 {
			if reply, _ := r.answer(validator, q, false); reply == nil {
				t.Fatal("a forged UDP question got no answer at all") // never silence
			}
		}
		if now >= next {
			seed = seed*1664525 + 1013904223
			next = now + 500*time.Millisecond + time.Duration(seed%1000)*time.Millisecond
			tries++
			if reply, _ := r.answer(validator, q, false); fullAnswer(t, reply) {
				ok++
			} else if reply == nil {
				t.Fatal("the validator's UDP question got no answer at all")
			} else if reply, _ := r.answer(validator, q, true); fullAnswer(t, reply) {
				ok++
			}
		}
		clk.Advance(step)
	}
	return tries, ok
}

// Proves SPEC §8: a forger who cycles through more sources than the UDP table holds, so that each victim is forgotten before it is asked for again, gets no victim more than twenty full answers in a second, and every victim a truncated answer for the rest.
func TestDNSForgottenSourceNoFreshSecond(t *testing.T) {
	r, clk := floodResponder(nil)
	q := rawQuestion(t, 1, wildcardChallengeName, dns.TypeSOA)
	const victims, rounds = defaultDNSRateSources + 1, 100
	toFirst, bytesIn, bytesOut := 0, 0, 0
	for range rounds {
		for v := range victims {
			src := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, byte(v >> 8), byte(v)}), 32)
			reply, _ := r.answer(src, q, false)
			if reply == nil {
				t.Fatal("a UDP question got no answer at all")
			}
			bytesIn += len(q)
			bytesOut += len(reply)
			if v == 0 && fullAnswerOrApex(t, reply) {
				toFirst++
			}
		}
		clk.Advance(time.Millisecond) // all rounds within one second
	}
	t.Logf("one victim got %d full answers in %v; bytes in %d, out %d (%.2fx)", toFirst, rounds*time.Millisecond, bytesIn, bytesOut, float64(bytesOut)/float64(bytesIn))
	if toFirst > defaultDNSRate {
		t.Errorf("one source got %d answers within a second, over its %d", toFirst, defaultDNSRate)
	}
	if c := r.counts.load(); c.Answered > defaultDNSAnswerBudget {
		t.Errorf("%d full answers in a second, over the budget of %d", c.Answered, defaultDNSAnswerBudget)
	}
}

// fullAnswerOrApex reports whether reply is not truncated and has records.
func fullAnswerOrApex(t testing.TB, reply []byte) bool {
	t.Helper()
	m := new(dns.Msg)
	if err := m.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	return !m.Truncated && len(m.Answer)+len(m.Ns) > 0
}

// Proves SPEC §8: all UDP sources together have a hundred full answers at a challenge name a second; beyond that each gets the truncated answer, no longer than its question, while refusals, which are never longer than their question, are not counted against it; the next second the budget is whole again.
func TestDNSAnswerBudget(t *testing.T) {
	r, clk := floodResponder(nil)
	q := rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT)
	src := func(i int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 32)
	}
	for i := range defaultDNSAnswerBudget {
		if reply, _ := r.answer(src(i%50), q, false); !fullAnswer(t, reply) {
			t.Fatalf("full answer %d not given", i+1)
		}
	}
	reply, _ := r.answer(src(60), q, false)
	m := new(dns.Msg)
	if err := m.Unpack(reply); err != nil || !m.Truncated || len(m.Answer)+len(m.Ns)+len(m.Extra) != 0 || len(reply) > len(q) {
		t.Fatalf("over the budget: %d bytes to %d: %v", len(reply), len(q), m)
	}
	refused := rawQuestion(t, 2, "www.example.org.", dns.TypeA)
	if reply, _ := r.answer(src(61), refused, false); reply == nil || len(reply) > len(refused) {
		t.Fatal("a refusal over the budget was not given in full")
	} else if err := m.Unpack(reply); err != nil || m.Truncated || m.Rcode != dns.RcodeRefused {
		t.Fatalf("a refusal over the budget: %v", m)
	}
	// Proves SPEC §8: over TCP the budget does not apply.
	if reply, _ := r.answer(src(60), q, true); !fullAnswer(t, reply) {
		t.Fatal("over TCP, the budget was applied")
	}
	if c := r.counts.load(); c.OverBudget != 1 || c.Answered != defaultDNSAnswerBudget+1 || c.Refused != 1 {
		t.Fatalf("counts %+v", c)
	}
	clk.Advance(time.Second)
	if reply, _ := r.answer(src(60), q, false); !fullAnswer(t, reply) {
		t.Fatal("the next second, the budget was not whole")
	}
}

// Proves SPEC §8: a truncated answer, for the rate or for the budget, to every kind of question that is answered at all is never longer than the question.
func TestDNSTruncatedNoLonger(t *testing.T) {
	for _, row := range dnsRows() {
		if row.drop {
			continue
		}
		for _, spend := range []string{"rate", "budget"} {
			r, _ := floodResponder(nil)
			r.udpRate, r.budget = newHeldRateTable(1, 16), newAnswerBudget(1)
			src := netip.MustParsePrefix("192.0.2.1/32")
			if spend == "rate" {
				r.answer(src, rawQuestion(t, 9, "www.example.org.", dns.TypeA), false)
			} else {
				r.answer(netip.MustParsePrefix("192.0.2.2/32"), rawQuestion(t, 9, wildcardChallengeName, dns.TypeNS), false)
			}
			q := row.q(t, 1)
			reply, _ := r.answer(src, q, false)
			if reply == nil {
				t.Fatalf("%s, %s spent: no answer", row.what, spend)
			}
			m := new(dns.Msg)
			if err := m.Unpack(reply); err != nil {
				t.Fatal(err)
			}
			if m.Truncated && (len(reply) > len(q) || len(m.Answer)+len(m.Ns)+len(m.Extra) != 0) {
				t.Fatalf("%s, %s spent: %d bytes to %d", row.what, spend, len(reply), len(q))
			}
		}
	}
}

// Proves SPEC §8: a question red refuses, and one at a challenge name for anything but TXT, reads nothing of what is held, so takes no lock of red's state: only a TXT question at a challenge name reads it, and only for its one name.
func TestDNSRefusedReadsNothingHeld(t *testing.T) {
	reads := 0
	r, _ := floodResponder(&reads)
	for i := range 1000 {
		src := netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 32)
		for _, q := range [][]byte{
			rawQuestion(t, 1, "www.example.org.", dns.TypeA),
			rawQuestion(t, 1, "_acme-challenge.a.b."+zone+".", dns.TypeTXT),
			rawQuestion(t, 1, wildcardChallengeName, dns.TypeANY),
			rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT, func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }),
			rawQuestion(t, 1, wildcardChallengeName, dns.TypeSOA),
			rawQuestion(t, 1, wildcardChallengeName, dns.TypeNS),
		} {
			_, _ = r.answer(src, q, true)
		}
	}
	if reads != 0 {
		t.Errorf("6000 questions that need nothing held read what is held %d times", reads)
	}
	_, _ = r.answer(netip.MustParsePrefix("192.0.2.1/32"), rawQuestion(t, 1, "_ACME-challenge.W."+strings.ToUpper(zone)+".", dns.TypeTXT), false)
	if reads != 1 {
		t.Errorf("a TXT question at a challenge name read what is held %d times", reads)
	}
}

// Proves SPEC §8: within its source's rate, an answer at a challenge name with no value is never longer than its question and ApexGain, in any letter case: the bound on what a forger can make red reflect at a victim.
func TestDNSAmplificationBound(t *testing.T) {
	r, _ := floodResponder(nil)
	worst, worstName := 0.0, ""
	for _, name := range []string{
		"_acme-challenge.a." + zone + ".",
		"_ACME-CHALLENGE.A." + strings.ToUpper(zone) + ".",
		wildcardChallengeName,
	} {
		for _, qt := range []uint16{dns.TypeSOA, dns.TypeNS, dns.TypeTXT, dns.TypeA} {
			q := rawQuestion(t, 1, name, qt)
			reply, _ := r.answer(netip.MustParsePrefix("192.0.2.1/32"), q, false)
			ratio := float64(len(reply)) / float64(len(q))
			if ratio > worst {
				worst, worstName = ratio, name+" "+dns.TypeToString[qt]
			}
			if (name != wildcardChallengeName || qt != dns.TypeTXT) && len(reply) > len(q)+dnsanswer.ApexGain(nsServer) {
				t.Errorf("%s %s: %d bytes to %d", name, dns.TypeToString[qt], len(reply), len(q))
			}
		}
	}
	t.Logf("worst byte ratio %.2fx at %s (one value held)", worst, worstName)
}

// Proves SPEC §8: a TCP connection's IPv6 source is its /48, an IPv4 one its address; UDP keeps the /64 of red's other limits.
func TestDNSTCPSourceOf(t *testing.T) {
	for _, c := range []struct{ addr, tcp, udp string }{
		{"192.0.2.7", "192.0.2.7/32", "192.0.2.7/32"},
		{"::ffff:192.0.2.7", "192.0.2.7/32", "192.0.2.7/32"},
		{"2001:db8:1:2:3::1", "2001:db8:1::/48", "2001:db8:1:2::/64"},
		{"2001:db8:1:ffff::1", "2001:db8:1::/48", "2001:db8:1:ffff::/64"},
	} {
		a := netip.MustParseAddr(c.addr)
		if p, ok := tcpSourceOf(a); !ok || p.String() != c.tcp {
			t.Errorf("tcp %s: %v", c.addr, p)
		}
		if p, ok := sourceOf(a); !ok || p.String() != c.udp {
			t.Errorf("udp %s: %v", c.addr, p)
		}
	}
	// Proves SPEC §8: two /64s of one /48 share one TCP rate.
	r, _ := floodResponder(nil)
	q := rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT)
	for i := range 21 {
		a := netip.MustParseAddr("2001:db8:1:2::1")
		if i%2 == 1 {
			a = netip.MustParseAddr("2001:db8:1:3::1")
		}
		src, _ := tcpSourceOf(a)
		reply, closeConn := r.answer(src, q, true)
		if i < 20 && reply == nil {
			t.Fatalf("question %d refused", i+1)
		}
		if i == 20 && (reply != nil || !closeConn) {
			t.Fatal("a /48 had more than twenty a second over TCP")
		}
	}
}

// BenchmarkDNSAnswerFreshSource is the cost of one question from a source
// new to the UDP table, at a challenge name, on the listener's one UDP
// goroutine: its inverse is the packet rate at which the socket's queue
// overflows and every asker starts to lose questions in the kernel.
func BenchmarkDNSAnswerFreshSource(b *testing.B) {
	r, _ := floodResponder(nil)
	q := rawQuestion(b, 1, "_ACME-CHALLENGE.A."+strings.ToUpper(zone)+".", dns.TypeSOA)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		src := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		_, _ = r.answer(src, q, false)
	}
}
