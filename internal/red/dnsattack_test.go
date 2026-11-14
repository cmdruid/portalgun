package red

// Proofs from the security review of the DNS responder (phase C). Each test
// asserts the property the responder should keep; a test that fails here is
// a finding, and becomes the failing test of its fix.

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/dnsanswer"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// attackResponder is a responder with red's default limits, holding one
// value for the wildcard "w"; calls counts how often it read what is held.
func attackResponder(calls *int) (*dnsResponder, *testutil.Clock) {
	clk := testutil.NewClock(time.Unix(1_800_000_000, 0))
	held := dnsanswer.Held{wildcardChallengeName: {challengeValue(1)}}
	return &dnsResponder{
		held: func() dnsanswer.Held {
			if calls != nil {
				*calls++
			}
			return held
		},
		nameServer: nsServer,
		rate:       newRateTable(defaultDNSRate, defaultDNSRateSources),
		clock:      clk,
		counts:     &dnsCounts{},
	}, clk
}

// answered reports whether reply is an answer with the challenge value.
func answered(t *testing.T, reply []byte) bool {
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

// Proves SPEC §8: over the limit a UDP question gets a truncated answer, which sends a real resolver to TCP and costs a forger nothing to receive.
//
// An attacker who forges a validator's address (learnable by ordering a
// certificate for a name of its own) at 200 packets a second fills that
// source's twenty answers in every window. The validator's UDP question is
// truncated, as designed; but its TCP retry is counted in the same table the
// forged packets filled, and closed with nothing sent. The truncated answer's
// promise, that TCP proves the address and gets an answer, is not kept.
func TestAttackForgedSourceDeniesTCPFallback(t *testing.T) {
	for _, rate := range []int{10, 20, 25, 40, 50, 100, 200} {
		tries, ok := forgedAgainstValidator(t, rate)
		t.Logf("forged %3d/s: validator answered %3d of %d (UDP, then TCP after truncation)", rate, ok, tries)
		if rate == 200 && ok < tries {
			t.Errorf("forged UDP at %d/s from the validator's address left %d of its %d questions unanswered: TCP after a truncated answer is closed", rate, tries-ok, tries)
		}
	}
}

// forgedAgainstValidator runs 60 seconds of forged UDP at attackRate a
// second from the validator's address, while the validator asks once a
// second at a varying moment and retries over TCP when truncated. It returns
// how many it asked and how many were answered.
func forgedAgainstValidator(t *testing.T, attackRate int) (tries, ok int) {
	r, clk := attackResponder(nil)
	validator := netip.MustParsePrefix("192.0.2.53/32")
	q := rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT)
	const seconds, step = 60, time.Millisecond
	next, seed := time.Duration(0), uint32(7)
	period := time.Second / time.Duration(attackRate)
	for now := time.Duration(0); now < seconds*time.Second; now += step {
		if now%period == 0 {
			_, _ = r.answer(validator, q, false) // forged: the answer goes to the validator, unread
		}
		if now >= next {
			seed = seed*1664525 + 1013904223
			next = now + 500*time.Millisecond + time.Duration(seed%1000)*time.Millisecond
			tries++
			if reply, _ := r.answer(validator, q, false); answered(t, reply) {
				ok++
			} else if reply, _ := r.answer(validator, q, true); answered(t, reply) {
				ok++
			}
		}
		clk.Advance(step)
	}
	return tries, ok
}

// Proves SPEC §8: twenty answers a second for each source address, counted in a table of at most 4096 sources.
//
// A reflector that forges more than 4096 victims round-robin evicts each
// victim before its next question, so every victim is answered at any rate.
func TestAttackRateTableEvictionLiftsPerSourceLimit(t *testing.T) {
	r, clk := attackResponder(nil)
	q := rawQuestion(t, 1, wildcardChallengeName, dns.TypeSOA)
	const victims, rounds = defaultDNSRateSources + 1, 100
	toFirst, bytesIn, bytesOut := 0, 0, 0
	for range rounds {
		for v := range victims {
			src := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, byte(v >> 8), byte(v)}), 32)
			reply, _ := r.answer(src, q, false)
			bytesIn += len(q)
			bytesOut += len(reply)
			m := new(dns.Msg)
			if v == 0 && reply != nil && m.Unpack(reply) == nil && !m.Truncated {
				toFirst++
			}
		}
		clk.Advance(time.Millisecond) // all rounds within one second
	}
	t.Logf("one victim got %d full answers in %v; bytes in %d, out %d (%.2fx)", toFirst, rounds*time.Millisecond, bytesIn, bytesOut, float64(bytesOut)/float64(bytesIn))
	if toFirst > defaultDNSRate {
		t.Errorf("one source got %d answers within a second, over its %d", toFirst, defaultDNSRate)
	}
}

// Proves SPEC §8: every other name is refused, and nothing of a question costs red more than its answer.
//
// A question for a name that is not a challenge name still reads what is
// held, which takes red's state lock and walks every grant, for every
// packet from a fresh (forged) source.
func TestAttackRefusedNameReadsHeld(t *testing.T) {
	calls := 0
	r, _ := attackResponder(&calls)
	for i := range 1000 {
		src := netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), 32)
		_, _ = r.answer(src, rawQuestion(t, 1, "www.example.org.", dns.TypeA), false)
	}
	if calls != 0 {
		t.Errorf("1000 questions for a name that is not a challenge name read what is held %d times", calls)
	}
}

// The worst ratio of answer to question at a challenge name with no value,
// over UDP, within the source's rate: logged for the report, and held to the
// stated bound.
func TestAttackAmplificationRatio(t *testing.T) {
	r, _ := attackResponder(nil)
	worst, worstName := 0.0, ""
	for _, name := range []string{
		"_acme-challenge.a." + zone + ".",
		"_ACME-CHALLENGE.A." + strings.ToUpper(zone) + ".",
		wildcardChallengeName,
	} {
		for _, qt := range []uint16{dns.TypeSOA, dns.TypeNS, dns.TypeTXT, dns.TypeA} {
			q := rawQuestion(t, 1, name, qt)
			src := netip.MustParsePrefix("192.0.2.1/32")
			reply, _ := r.answer(src, q, false)
			ratio := float64(len(reply)) / float64(len(q))
			if ratio > worst {
				worst, worstName = ratio, name+" "+dns.TypeToString[qt]
			}
			if !strings.EqualFold(name, wildcardChallengeName) && len(reply) > len(q)+dnsanswer.ApexGain(nsServer) {
				t.Errorf("%s: %d bytes to %d", name, len(reply), len(q))
			}
		}
	}
	t.Logf("worst byte ratio %.2fx at %s (one value held)", worst, worstName)
}

// BenchmarkAttackAnswer is the cost of one forged question from a fresh
// source on the listener's one UDP goroutine: its inverse is the packet rate
// at which the socket's queue overflows and every asker, a validator too,
// starts to lose questions in the kernel.
func BenchmarkAttackAnswer(b *testing.B) {
	r, _ := attackResponder(nil)
	q := rawQuestion(b, 1, "_ACME-CHALLENGE.A."+strings.ToUpper(zone)+".", dns.TypeSOA)
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		src := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		_, _ = r.answer(src, q, false)
	}
}
