package red

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/dnsanswer"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// rawQuestion is a question for name and qtype with this id, changed by
// each of more, packed.
func rawQuestion(t testing.TB, id uint16, name string, qtype uint16, more ...func(*dns.Msg)) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.Id = id
	for _, f := range more {
		f(m)
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// headerAndFirst is the length of q's header and first question alone: the
// whole of an answer with no records to q.
func headerAndFirst(t testing.TB, q []byte) int {
	t.Helper()
	m := new(dns.Msg)
	if err := m.Unpack(q); err != nil {
		t.Fatal(err)
	}
	n := 12
	if len(m.Question) > 0 {
		n += len(dns.Fqdn(m.Question[0].Name)) + 1 + 4
		if m.Question[0].Name == "." {
			n--
		}
	}
	return n
}

// udpFrom is a UDP socket bound to src on loopback, talking to addr.
func udpFrom(t testing.TB, src, addr string) *net.UDPConn {
	t.Helper()
	c, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(src+":0")), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// readUDP reads one datagram, waiting at most within.
func readUDP(t testing.TB, c *net.UDPConn) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	buf := make([]byte, 65536)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// tcpFrom is a TCP connection from src on loopback to addr.
func tcpFrom(t testing.TB, src, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(src + ":0")), Timeout: within}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func writeTCP(t testing.TB, c net.Conn, msg []byte) {
	t.Helper()
	out := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	if _, err := c.Write(append(out, msg...)); err != nil {
		t.Fatal(err)
	}
}

// readTCP reads one framed message, or returns nil if the connection ends
// first with nothing more sent.
func readTCP(t testing.TB, c net.Conn) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || isReset(err) {
			return nil
		}
		t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func isReset(err error) bool { return strings.Contains(err.Error(), "connection reset") }

// closedQuietly reports whether c is closed by red with nothing sent.
func closedQuietly(t testing.TB, c net.Conn) bool {
	t.Helper()
	return readTCP(t, c) == nil
}

// heldWith loads a wildcard and has its machine give red n values; it returns
// the listener's address.
func (f *wildcardFixture) heldWith(t *testing.T, n int) string {
	t.Helper()
	_, _, hb := f.holder(t)
	for i := 1; i <= n; i++ {
		hb.send(t, tunnel.TypeChallenge, challengeValue(i))
		hb.nextOf(t, tunnel.TypeChallengeServed)
	}
	return f.r.DNSAddr()
}

// listener returns red's DNS listener.
func (f *wildcardFixture) listener() *dnsListener {
	f.r.impl.dnsMu.Lock()
	defer f.r.impl.dnsMu.Unlock()
	return f.r.impl.dns
}

// The rows of TestDNSAnswers: what each kind of question gets.
type dnsRow struct {
	what  string
	q     func(t testing.TB, id uint16) []byte
	drop  bool
	rcode int
	aa    bool
	ans   int // records in the answer section
	// length is the answer's exact length; 0 means headerAndFirst(q).
	length int
	auth   int    // records in the authority section: the SOA
	kind   uint16 // the type of the answer section's records, if not TXT
}

// nsServer is the name server red gives for its zone's challenge names.
const nsServer = "tunnel." + zone + "."

// serverNameLen is how many bytes the name server's name takes in an answer
// to a question for name: a label and a pointer when the question spells the
// zone in lower case, the whole name otherwise.
func serverNameLen(name string) int {
	if strings.HasSuffix(name, "."+zone+".") {
		return len("tunnel") + 1 + 2
	}
	return len(nsServer) + 1
}

// nsLen and soaLen are the packed length of the NS and SOA records at name.
func nsLen(name string) int { return 2 + 10 + serverNameLen(name) }

func soaLen(name string) int { return 2 + 10 + serverNameLen(name) + len("hostmaster") + 1 + 2 + 20 }

func dnsRows() []dnsRow {
	mixed := "_ACME-Challenge.W." + strings.ToUpper(zone) + "."
	unheld := "_acme-challenge.nobody." + zone + "."
	unheld63 := strings.ToUpper("_acme-challenge." + strings.Repeat("c", 63) + "." + zone + ".")
	q := func(name string, qtype uint16, more ...func(*dns.Msg)) func(testing.TB, uint16) []byte {
		return func(t testing.TB, id uint16) []byte { return rawQuestion(t, id, name, qtype, more...) }
	}
	txtLen := func(name string, n int) int { return 12 + len(name) + 1 + 4 + n*(2+10+1+43) }
	qLen := func(name string) int { return 12 + len(name) + 1 + 4 }
	noRD := func(m *dns.Msg) { m.RecursionDesired = false }
	edns := func(m *dns.Msg) { m.SetEdns0(4096, true) }
	cls := func(c uint16) func(*dns.Msg) { return func(m *dns.Msg) { m.Question[0].Qclass = c } }
	op := func(o int) func(*dns.Msg) { return func(m *dns.Msg) { m.Opcode = o } }
	return []dnsRow{
		// Proves SPEC §8: a TXT question at a challenge name gets every value held, with the question's own spelling of the name, authoritatively, with no recursion offered.
		{"txt, mixed case", q(mixed, dns.TypeTXT), false, dns.RcodeSuccess, true, 4, txtLen(mixed, 4), 0, 0},
		// Proves SPEC §8: the RD bit of a question changes nothing but itself in the answer.
		{"txt, no RD", q(wildcardChallengeName, dns.TypeTXT, noRD), false, dns.RcodeSuccess, true, 4, txtLen(wildcardChallengeName, 4), 0, 0},
		// Proves SPEC §8: EDNS in a question is ignored: the answer carries no OPT record and stays within 512 bytes, whatever size the question advertises.
		{"txt, EDNS 4096", q(wildcardChallengeName, dns.TypeTXT, edns), false, dns.RcodeSuccess, true, 4, txtLen(wildcardChallengeName, 4), 0, 0},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer with the zone's SOA in its authority section, no longer than the question and the SOA.
		{"a at the challenge name", q(wildcardChallengeName, dns.TypeA), false, dns.RcodeSuccess, true, 0, qLen(wildcardChallengeName) + soaLen(wildcardChallengeName), 1, 0},
		// Proves SPEC §8: any other kind of question at a challenge name gets an empty answer with the SOA, owned by the question's spelling, and EDNS in it is ignored.
		{"aaaa at the challenge name, EDNS", q(mixed, dns.TypeAAAA, edns), false, dns.RcodeSuccess, true, 0, qLen(mixed) + soaLen(mixed), 1, 0},
		// Proves SPEC §8: an NS question at a challenge name gets the one name server, tunnel.<zone>.
		{"ns at the challenge name", q(wildcardChallengeName, dns.TypeNS), false, dns.RcodeSuccess, true, 1, qLen(wildcardChallengeName) + nsLen(wildcardChallengeName), 0, dns.TypeNS},
		// Proves SPEC §8: an NS question at a challenge name in mixed case gets the name server under the question's spelling.
		{"ns at the challenge name, mixed case", q(mixed, dns.TypeNS), false, dns.RcodeSuccess, true, 1, qLen(mixed) + nsLen(mixed), 0, dns.TypeNS},
		// Proves SPEC §8: an SOA question at a challenge name gets the zone's SOA.
		{"soa at the challenge name", q(wildcardChallengeName, dns.TypeSOA), false, dns.RcodeSuccess, true, 1, qLen(wildcardChallengeName) + soaLen(wildcardChallengeName), 0, dns.TypeSOA},
		// Proves SPEC §8: an SOA question at a challenge name in mixed case gets the SOA under the question's spelling: the largest answer with no value.
		{"soa at the challenge name, mixed case", q(mixed, dns.TypeSOA), false, dns.RcodeSuccess, true, 1, qLen(mixed) + soaLen(mixed), 0, dns.TypeSOA},
		// Proves SPEC §8: an NS question at the challenge name of a label nobody holds gets the one name server.
		{"ns at an unheld label", q(unheld, dns.TypeNS), false, dns.RcodeSuccess, true, 1, qLen(unheld) + nsLen(unheld), 0, dns.TypeNS},
		// Proves SPEC §8: a TXT question at the challenge name of a 63-byte label nobody holds gets no value, with the SOA under the question's spelling, in its question and ApexGain exactly.
		{"txt at an unheld 63-byte label, capitals", q(unheld63, dns.TypeTXT), false, dns.RcodeSuccess, true, 0, qLen(unheld63) + dnsanswer.ApexGain(nsServer), 1, 0},
		// Proves SPEC §8: a challenge name with two labels between the prefix and the zone is refused.
		{"two labels under the prefix", q("_acme-challenge.a.w."+zone+".", dns.TypeNS), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: every other name is refused, with no records, no longer than the question.
		{"another name", q("www."+zone+".", dns.TypeA), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a name below a challenge name is refused.
		{"below the challenge name", q("x."+wildcardChallengeName, dns.TypeTXT), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a refusal of a question with EDNS carries no OPT record and is shorter than the question.
		{"another name, EDNS", q("www."+zone+".", dns.TypeTXT, edns), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: the root is refused.
		{"the root", q(".", dns.TypeNS), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a question of a class other than IN is refused.
		{"class CHAOS", q(wildcardChallengeName, dns.TypeTXT, cls(dns.ClassCHAOS)), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a question for ANY is refused, even at a challenge name.
		{"any", q(wildcardChallengeName, dns.TypeANY), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a question for a zone transfer is refused, even at a challenge name.
		{"axfr", q(wildcardChallengeName, dns.TypeAXFR), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a question for a zone transfer is refused, even at a challenge name.
		{"ixfr", q(wildcardChallengeName, dns.TypeIXFR), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a message of two questions is refused, answering the first alone.
		{"two questions", q(wildcardChallengeName, dns.TypeTXT, func(m *dns.Msg) {
			m.Question = append(m.Question, dns.Question{Name: wildcardChallengeName, Qtype: dns.TypeA, Qclass: dns.ClassINET})
		}), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a message with no question is refused.
		{"no question", q(wildcardChallengeName, dns.TypeTXT, func(m *dns.Msg) { m.Question = nil }), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a query with a record in its answer section is refused.
		{"records in the answer section", q(wildcardChallengeName, dns.TypeTXT, func(m *dns.Msg) {
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: wildcardChallengeName, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 1)}}
		}), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: an inverse query is refused.
		{"opcode iquery", q(wildcardChallengeName, dns.TypeTXT, op(dns.OpcodeIQuery)), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a status query is refused.
		{"opcode status", q(wildcardChallengeName, dns.TypeTXT, op(dns.OpcodeStatus)), false, dns.RcodeRefused, false, 0, 0, 0, 0},
		// Proves SPEC §8: a response is dropped with no reply.
		{"a response", q(wildcardChallengeName, dns.TypeTXT, func(m *dns.Msg) { m.Response = true }), true, 0, false, 0, 0, 0, 0},
		// Proves SPEC §8: an update is dropped with no reply.
		{"an update", q(wildcardChallengeName, dns.TypeSOA, op(dns.OpcodeUpdate)), true, 0, false, 0, 0, 0, 0},
		// Proves SPEC §8: a notify is dropped with no reply.
		{"a notify", q(wildcardChallengeName, dns.TypeSOA, op(dns.OpcodeNotify)), true, 0, false, 0, 0, 0, 0},
		// Proves SPEC §8: a message shorter than a header is dropped with no reply.
		{"eleven bytes", func(testing.TB, uint16) []byte { return make([]byte, 11) }, true, 0, false, 0, 0, 0, 0},
		// Proves SPEC §8: a message the library cannot read is dropped with no reply.
		{"a header that promises a question", func(_ testing.TB, id uint16) []byte {
			return []byte{byte(id >> 8), byte(id), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'x'}
		}, true, 0, false, 0, 0, 0, 0},
		// Proves SPEC §8: a message longer than 512 bytes is dropped with no reply.
		{"513 bytes", q(wildcardChallengeName, dns.TypeTXT, func(m *dns.Msg) {
			o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 512}}
			o.Option = []dns.EDNS0{&dns.EDNS0_PADDING{Padding: make([]byte, 513-12-len(wildcardChallengeName)-1-4-11-4)}}
			m.Extra = []dns.RR{o}
		}), true, 0, false, 0, 0, 0, 0},
	}
}

// checkAnswer checks an answer b to the question raw against the row.
func checkAnswer(t testing.TB, network string, row dnsRow, raw, b []byte) {
	t.Helper()
	if len(b) > maxDNSMessage {
		t.Errorf("%s %s: %d bytes", network, row.what, len(b))
	}
	want := row.length
	if want == 0 {
		want = headerAndFirst(t, raw)
	}
	switch {
	case row.rcode == dns.RcodeRefused && len(b) > len(raw):
		t.Errorf("%s %s: a refusal of %d bytes to a question of %d", network, row.what, len(b), len(raw))
	case row.rcode == dns.RcodeSuccess && row.kind != 0 || row.auth != 0:
		if len(b) > len(raw)+dnsanswer.ApexGain(nsServer) {
			t.Errorf("%s %s: %d bytes to a question of %d, over the bound", network, row.what, len(b), len(raw))
		}
	}
	if len(b) != want {
		t.Errorf("%s %s: %d bytes, want %d", network, row.what, len(b), want)
	}
	q, a := new(dns.Msg), new(dns.Msg)
	if err := q.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	if err := a.Unpack(b); err != nil {
		t.Fatalf("%s %s: the answer does not parse: %v", network, row.what, err)
	}
	rd := q.RecursionDesired && q.Opcode == dns.OpcodeQuery
	switch {
	case a.Id != q.Id || !a.Response || a.Opcode != q.Opcode:
		t.Errorf("%s %s: header %v", network, row.what, a.MsgHdr)
	case a.Rcode != row.rcode:
		t.Errorf("%s %s: code %s, want %s", network, row.what, dns.RcodeToString[a.Rcode], dns.RcodeToString[row.rcode])
	case a.Authoritative != row.aa || a.Truncated || a.RecursionAvailable || a.RecursionDesired != rd || a.Zero || a.AuthenticatedData:
		t.Errorf("%s %s: flags %v", network, row.what, a.MsgHdr)
	case len(a.Answer) != row.ans || len(a.Ns) != row.auth || len(a.Extra) != 0:
		t.Errorf("%s %s: %d answers, %d authority, %d additional", network, row.what, len(a.Answer), len(a.Ns), len(a.Extra))
	}
	for _, rr := range append(append([]dns.RR(nil), a.Answer...), a.Ns...) {
		if rr.Header().Name != q.Question[0].Name {
			t.Errorf("%s %s: the name %q is not the question's spelling", network, row.what, rr.Header().Name)
		}
	}
	for _, rr := range a.Answer {
		if row.kind != 0 && rr.Header().Rrtype != row.kind {
			t.Errorf("%s %s: an answer of type %s", network, row.what, dns.TypeToString[rr.Header().Rrtype])
		}
		if ns, ok := rr.(*dns.NS); ok && ns.Ns != nsServer {
			t.Errorf("%s %s: name server %q", network, row.what, ns.Ns)
		}
	}
	for _, rr := range append(append([]dns.RR(nil), a.Answer...), a.Ns...) {
		if soa, ok := rr.(*dns.SOA); ok && (soa.Ns != nsServer || soa.Mbox != "hostmaster."+nsServer || soa.Serial != 1 || soa.Minttl != 1) {
			t.Errorf("%s %s: SOA %v", network, row.what, soa)
		}
	}
}

// Proves SPEC §8: over UDP and TCP, each kind of question gets exactly its answer, and a response, an update, a notify and a message that cannot be read get nothing.
func TestDNSAnswers(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 4)
	l := f.listener()
	probe := func(t testing.TB, id uint16) []byte { return rawQuestion(t, id, wildcardChallengeName, dns.TypeA) }
	for i, row := range dnsRows() {
		t.Run(row.what, func(t *testing.T) {
			// Each row begins a new second on red's clock, so that the rate
			// stays out of the way.
			f.clock.Advance(time.Second)
			id := uint16(1000 + i)
			raw := row.q(t, id)
			// UDP: a dropped message is followed by a probe, and the next
			// datagram must answer the probe.
			u := udpFrom(t, "127.0.0.1", addr)
			if _, err := u.Write(raw); err != nil {
				t.Fatal(err)
			}
			if row.drop {
				if _, err := u.Write(probe(t, id+1)); err != nil {
					t.Fatal(err)
				}
				var a dns.Msg
				if err := a.Unpack(readUDP(t, u)); err != nil || a.Id != id+1 {
					t.Fatalf("udp: the first datagram back is not the probe's answer: %v", a.MsgHdr)
				}
			} else {
				checkAnswer(t, "udp", row, raw, readUDP(t, u))
			}
			// TCP: a dropped message closes the connection with nothing sent.
			c := tcpFrom(t, "127.0.0.1", addr)
			writeTCP(t, c, raw)
			b := readTCP(t, c)
			switch {
			case row.drop && b != nil:
				t.Fatalf("tcp: answered %d bytes", len(b))
			case !row.drop && b == nil:
				t.Fatal("tcp: closed with no answer")
			case !row.drop:
				checkAnswer(t, "tcp", row, raw, b)
			}
			// The next row's connection must find room.
			_ = c.Close()
			testutil.Eventually(t, within, "the connection let go", func() bool { n, _ := l.gate.counts(); return n == 0 })
		})
	}
}

// Proves SPEC §8: over UDP and TCP, a TXT question at a challenge name while no value is held gets an empty answer with the zone's SOA in its authority section, owned by the question's own spelling, no longer than the question and the SOA.
func TestDNSTXTWithoutValues(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 0)
	l := f.listener()
	for i, name := range []string{wildcardChallengeName, "_ACME-Challenge.W." + strings.ToUpper(zone) + "."} {
		row := dnsRow{what: "txt without values " + name, rcode: dns.RcodeSuccess, aa: true, length: 12 + len(name) + 1 + 4 + soaLen(name), auth: 1}
		raw := rawQuestion(t, uint16(i), name, dns.TypeTXT)
		u := udpFrom(t, "127.0.0.1", addr)
		if _, err := u.Write(raw); err != nil {
			t.Fatal(err)
		}
		checkAnswer(t, "udp", row, raw, readUDP(t, u))
		c := tcpFrom(t, "127.0.0.1", addr)
		writeTCP(t, c, raw)
		b := readTCP(t, c)
		if b == nil {
			t.Fatal("tcp: closed with no answer")
		}
		checkAnswer(t, "tcp", row, raw, b)
		_ = c.Close()
		testutil.Eventually(t, within, "the connection let go", func() bool { n, _ := l.gate.counts(); return n == 0 })
	}
}

// Proves SPEC §8: a question over its source's rate over UDP gets a truncated answer with no records, no longer than the question, and the same over TCP closes the connection.
func TestDNSRateOverSocket(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 1)
	u := udpFrom(t, "127.0.0.1", addr)
	ask := func(id uint16, opts ...func(*dns.Msg)) (*dns.Msg, int, int) {
		raw := rawQuestion(t, id, wildcardChallengeName, dns.TypeTXT, opts...)
		if _, err := u.Write(raw); err != nil {
			t.Fatal(err)
		}
		b := readUDP(t, u)
		a := new(dns.Msg)
		if err := a.Unpack(b); err != nil || a.Id != id {
			t.Fatalf("answer %d: %v", id, err)
		}
		return a, len(b), len(raw)
	}
	for i := range 20 {
		if a, _, _ := ask(uint16(i)); a.Truncated || len(a.Answer) != 1 {
			t.Fatalf("question %d: %v", i+1, a)
		}
	}
	// Proves SPEC §8: the twenty-first question in a second from one source is truncated.
	for _, edns := range []bool{false, true} {
		var opts []func(*dns.Msg)
		if edns {
			opts = append(opts, func(m *dns.Msg) { m.SetEdns0(4096, false) })
		}
		a, n, qn := ask(21, opts...)
		if !a.Truncated || a.Rcode != dns.RcodeSuccess || len(a.Answer)+len(a.Ns)+len(a.Extra) != 0 || a.RecursionAvailable || a.Authoritative {
			t.Fatalf("over the rate: %v", a)
		}
		if n > qn {
			t.Fatalf("over the rate: %d bytes to a question of %d", n, qn)
		}
	}
	// Proves SPEC §8: a source's TCP questions are counted apart from its UDP ones: with its UDP second spent, twenty TCP questions are answered; the twenty-first, over the rate, closes the connection with nothing sent.
	for i := 0; i < 21; {
		c := tcpFrom(t, "127.0.0.1", addr)
		for j := 0; j < 7 && i < 21; j, i = j+1, i+1 {
			writeTCP(t, c, rawQuestion(t, uint16(30+i), wildcardChallengeName, dns.TypeTXT))
			got := readTCP(t, c)
			if i < 20 && got == nil {
				t.Fatalf("tcp question %d not answered", i+1)
			}
			if i == 20 && got != nil {
				t.Fatal("tcp: answered over the rate")
			}
		}
	}
	// Proves SPEC §8: the next second, the source is served again.
	f.clock.Advance(time.Second)
	if a, _, _ := ask(60); a.Truncated || len(a.Answer) != 1 {
		t.Fatalf("the next second: %v", a)
	}
	c := tcpFrom(t, "127.0.0.1", addr)
	writeTCP(t, c, rawQuestion(t, 61, wildcardChallengeName, dns.TypeTXT))
	if b := readTCP(t, c); b == nil {
		t.Fatal("tcp: not served the next second")
	}
	got := f.r.DNSCounts()
	if got.Truncated != 2 || got.TCPOverRate != 1 || got.Answered != 42 {
		t.Fatalf("counts %+v", got)
	}
}

// Proves SPEC §8: a flood of 5000 forged sources through the socket leaves the table of sources at its bound of 4096, every forged question gets an answer, full or truncated, never silence, at most 100 of them full in the second, and a real source keeps its share: each of its questions is answered over UDP, or truncated and then answered over TCP.
func TestDNSRateFloodOverSocket(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 1)
	real := udpFrom(t, "127.0.0.1", addr)
	raw := rawQuestion(t, 7, wildcardChallengeName, dns.TypeTXT)
	before := f.r.DNSCounts()
	replied := func() uint64 {
		c := f.r.DNSCounts()
		return c.Answered + c.Truncated + c.OverBudget - before.Answered - before.Truncated - before.OverBudget
	}
	served, viaTCP := 0, 0
	for i := range 5000 {
		src := fmt.Sprintf("127.1.%d.%d", i/250, 1+i%250)
		c, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(src+":0")), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(addr)))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Write(raw)
		_ = c.Close()
		if err != nil {
			t.Fatal(err)
		}
		if (i+1)%50 == 0 {
			// The socket's buffer is not unbounded: wait for red to catch up.
			sent := uint64(i + 1 + served + viaTCP)
			testutil.Eventually(t, within, "the forged questions so far counted", func() bool {
				return replied() == sent
			})
		}
		if i%250 == 0 {
			if _, err := real.Write(raw); err != nil {
				t.Fatal(err)
			}
			var a dns.Msg
			if err := a.Unpack(readUDP(t, real)); err != nil || (!a.Truncated && len(a.Answer) != 1) {
				t.Fatalf("the real source refused after %d forged: %v", i, a.MsgHdr)
			}
			if a.Truncated {
				c := tcpFrom(t, "127.0.0.1", addr)
				writeTCP(t, c, raw)
				if err := a.Unpack(readTCP(t, c)); err != nil || a.Truncated || len(a.Answer) != 1 {
					t.Fatalf("the real source refused over TCP after %d forged: %v", i, a.MsgHdr)
				}
				_ = c.Close()
				viaTCP++
			}
			served++
		}
	}
	testutil.Eventually(t, within, "every forged question counted", func() bool {
		return replied() == uint64(5000+served+viaTCP)
	})
	if n := f.r.impl.dnsUDPRate.len(); n != 4096 {
		t.Fatalf("the table holds %d sources", n)
	}
	if full := f.r.DNSCounts().Answered - before.Answered - uint64(viaTCP); served != 20 || full > 100 {
		t.Fatalf("served %d, %d of them over TCP; %d full answers over UDP", served, viaTCP, full)
	}
}

// Proves SPEC §8: the rate is counted for each source, twenty a second, an IPv6 source by its /64, by the clock red is given.
func TestDNSRateTable(t *testing.T) {
	src := func(s string) netip.Prefix {
		p, ok := sourceOf(netip.MustParseAddr(s))
		if !ok {
			t.Fatal(s)
		}
		return p
	}
	tb := newRateTable(defaultDNSRate, defaultDNSRateSources)
	a, b := src("192.0.2.1"), src("192.0.2.2")
	v6a, v6b := src("2001:db8::1"), src("2001:db8::ffff:1")
	for i := range 20 {
		if !tb.allow(a, 0) {
			t.Fatalf("question %d refused", i+1)
		}
		// Two addresses of one /64, ten questions each.
		v6 := v6a
		if i%2 == 1 {
			v6 = v6b
		}
		if !tb.allow(v6, 0) {
			t.Fatalf("v6 question %d refused", i+1)
		}
	}
	for _, c := range []struct {
		src  netip.Prefix
		at   time.Duration
		want bool
	}{
		// Proves SPEC §8: the twenty-first question in a second is over the rate.
		{a, 999 * time.Millisecond, false},
		// Proves SPEC §8: another source has its own count.
		{b, 999 * time.Millisecond, true},
		// Proves SPEC §11: an IPv6 source is its /64: two addresses in one /64 share twenty.
		{v6b, 500 * time.Millisecond, false},
		// Proves SPEC §8: the next second the source is served again.
		{a, time.Second, true},
		// Proves SPEC §11: an IPv6 /64 is served again the next second.
		{v6a, time.Second, true},
	} {
		if got := tb.allow(c.src, c.at); got != c.want {
			t.Errorf("%v at %v: %v, want %v", c.src, c.at, got, c.want)
		}
	}
}

// Proves SPEC §8: a flood of 5000 forged sources neither grows the table past 4096 nor takes away a real source's twenty, and the oldest source is the one forgotten.
func TestDNSRateTableFlood(t *testing.T) {
	tb := newHeldRateTable(defaultDNSRate, defaultDNSRateSources)
	real := netip.MustParsePrefix("198.51.100.7/32")
	served := 0
	for i := range 5000 {
		forged := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
		tb.allow(forged, 0)
		if i%250 == 0 && tb.allow(real, 0) {
			served++
		}
		if tb.len() > defaultDNSRateSources {
			t.Fatalf("the table holds %d", tb.len())
		}
	}
	if served != 20 || tb.len() != defaultDNSRateSources {
		t.Fatalf("served %d, table %d", served, tb.len())
	}
	// The real source was heard last but one of all: it is held, and its
	// count with it.
	if tb.allow(real, 0) {
		t.Fatal("the real source's count was lost")
	}
	// Proves SPEC §8: a source forgotten from the UDP table while it is full of sources heard within the second does not start afresh: its second is spent.
	first := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 0}), 32)
	if tb.allow(first, 999*time.Millisecond) {
		t.Fatal("a forgotten source started afresh within the second")
	}
	// Proves SPEC §8: once a second has passed since the least recently heard source was heard, a new source has its twenty again.
	second := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, 1}), 32)
	for i := range 20 {
		if !tb.allow(second, time.Second) {
			t.Fatalf("question %d of a source new after the second refused", i+1)
		}
	}
	// The source whose second was spent is served when that second ends.
	if !tb.allow(first, 999*time.Millisecond+time.Second) {
		t.Fatal("a source whose second was spent was not served the next second")
	}
}

// Proves SPEC §8: the TCP table, whose sources cannot be forged, gives a source new to a full table its twenty at once.
func TestDNSTCPRateTableFull(t *testing.T) {
	tb := newRateTable(defaultDNSRate, defaultDNSRateSources)
	for i := range defaultDNSRateSources {
		tb.allow(netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32), 0)
	}
	src := netip.MustParsePrefix("198.51.100.7/32")
	for i := range 20 {
		if !tb.allow(src, 0) {
			t.Fatalf("question %d refused", i+1)
		}
	}
}

// Proves SPEC §8: the listener holds at most 256 TCP connections at once; the 257th is closed with nothing sent.
func TestDNSTCPTotal(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 1)
	for i := range 256 {
		tcpFrom(t, fmt.Sprintf("127.2.0.%d", 1+i/4), addr)
	}
	l := f.listener()
	testutil.Eventually(t, within, "256 connections held", func() bool { n, _ := l.gate.counts(); return n == 256 })
	c := tcpFrom(t, "127.2.1.1", addr)
	if !closedQuietly(t, c) {
		t.Fatal("the 257th was answered")
	}
	if got := f.r.DNSCounts(); got.TCPFull != 1 || got.TCPSourceFull != 0 {
		t.Fatalf("counts %+v", got)
	}
}

// Proves SPEC §8: one source holds at most four TCP connections; the fifth is closed with nothing sent, and another source is still served.
func TestDNSTCPPerSource(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 1)
	for range 4 {
		tcpFrom(t, "127.3.0.1", addr)
	}
	l := f.listener()
	testutil.Eventually(t, within, "four connections held", func() bool { n, _ := l.gate.counts(); return n == 4 })
	if !closedQuietly(t, tcpFrom(t, "127.3.0.1", addr)) {
		t.Fatal("the fifth was not closed")
	}
	other := tcpFrom(t, "127.3.0.2", addr)
	writeTCP(t, other, rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT))
	if readTCP(t, other) == nil {
		t.Fatal("another source was not served")
	}
	if got := f.r.DNSCounts(); got.TCPSourceFull != 1 || got.TCPFull != 0 {
		t.Fatalf("counts %+v", got)
	}
}

// Proves SPEC §8: a TCP connection is closed after eight questions; the ninth gets nothing.
func TestDNSTCPQuestions(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 1)
	c := tcpFrom(t, "127.0.0.1", addr)
	for i := range 8 {
		writeTCP(t, c, rawQuestion(t, uint16(i), wildcardChallengeName, dns.TypeTXT))
		if readTCP(t, c) == nil {
			t.Fatalf("question %d not answered", i+1)
		}
	}
	writeTCP(t, c, rawQuestion(t, 9, wildcardChallengeName, dns.TypeTXT))
	if !closedQuietly(t, c) {
		t.Fatal("the ninth question was answered")
	}
}

// Proves SPEC §8: a TCP connection is closed five seconds after it was accepted, by red's clock, whether it waits for a question or not.
func TestDNSTCPLife(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 1)
	l := f.listener()
	busy := tcpFrom(t, "127.0.0.1", addr)
	idle := tcpFrom(t, "127.0.0.2", addr)
	testutil.Eventually(t, within, "two connections held", func() bool { n, _ := l.gate.counts(); return n == 2 })
	for _, c := range []net.Conn{busy, idle} {
		writeTCP(t, c, rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT))
		if readTCP(t, c) == nil {
			t.Fatal("the first question not answered")
		}
	}
	f.clock.Advance(5*time.Second - time.Millisecond)
	writeTCP(t, busy, rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT))
	if readTCP(t, busy) == nil {
		t.Fatal("closed before five seconds")
	}
	f.clock.Advance(time.Millisecond)
	if !closedQuietly(t, idle) {
		t.Fatal("an idle connection outlived five seconds")
	}
	if !closedQuietly(t, busy) {
		t.Fatal("a connection outlived five seconds")
	}
	testutil.Eventually(t, within, "no connection held", func() bool { n, s := l.gate.counts(); return n == 0 && s == 0 })
}

// Proves SPEC §8: a TCP connection whose first question has not come whole within one second of its acceptance, by red's clock, is closed with nothing sent, and gives back its place; one whose first question came in time lives on.
func TestDNSTCPFirstQuestion(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 1)
	l := f.listener()
	silent := tcpFrom(t, "127.0.0.1", addr)
	partial := tcpFrom(t, "127.0.0.2", addr)
	prompt := tcpFrom(t, "127.0.0.3", addr)
	testutil.Eventually(t, within, "three connections held", func() bool { n, _ := l.gate.counts(); return n == 3 })
	q := rawQuestion(t, 1, wildcardChallengeName, dns.TypeTXT)
	if _, err := partial.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q[:5]...)); err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(time.Second - time.Millisecond)
	writeTCP(t, prompt, q)
	if readTCP(t, prompt) == nil {
		t.Fatal("a first question within the second not answered")
	}
	f.clock.Advance(time.Millisecond)
	if !closedQuietly(t, silent) {
		t.Fatal("a connection that sent nothing outlived its first second")
	}
	if !closedQuietly(t, partial) {
		t.Fatal("a connection with half a first question outlived its first second")
	}
	testutil.Eventually(t, within, "their places given back", func() bool { n, _ := l.gate.counts(); return n == 1 })
	f.clock.Advance(3 * time.Second)
	writeTCP(t, prompt, q)
	if readTCP(t, prompt) == nil {
		t.Fatal("a connection that asked in time closed before its life")
	}
}

// Proves SPEC §8: refused, dropped and over-limit questions are counted by reason, and none is logged: the log holds nothing of a question, its name or its address.
func TestDNSCountsNotLogged(t *testing.T) {
	f := newWildcardFixture(t)
	addr := f.heldWith(t, 1)
	logBefore := f.log.String()
	before := f.r.DNSCounts()
	byWhat := map[string]func(DNSCounts) uint64{
		"txt, mixed case":                   func(c DNSCounts) uint64 { return c.Answered },
		"a at the challenge name":           func(c DNSCounts) uint64 { return c.Answered },
		"another name":                      func(c DNSCounts) uint64 { return c.RefusedName },
		"below the challenge name":          func(c DNSCounts) uint64 { return c.RefusedName },
		"class CHAOS":                       func(c DNSCounts) uint64 { return c.RefusedClass },
		"any":                               func(c DNSCounts) uint64 { return c.RefusedType },
		"axfr":                              func(c DNSCounts) uint64 { return c.RefusedType },
		"two questions":                     func(c DNSCounts) uint64 { return c.RefusedForm },
		"opcode status":                     func(c DNSCounts) uint64 { return c.RefusedForm },
		"a response":                        func(c DNSCounts) uint64 { return c.DroppedResponse },
		"an update":                         func(c DNSCounts) uint64 { return c.DroppedUpdate },
		"a notify":                          func(c DNSCounts) uint64 { return c.DroppedUpdate },
		"eleven bytes":                      func(c DNSCounts) uint64 { return c.DroppedMalformed },
		"a header that promises a question": func(c DNSCounts) uint64 { return c.DroppedMalformed },
		"513 bytes":                         func(c DNSCounts) uint64 { return c.DroppedMalformed },
	}
	u := udpFrom(t, "127.0.0.1", addr)
	for i, row := range dnsRows() {
		count := byWhat[row.what]
		if count == nil {
			continue
		}
		f.clock.Advance(time.Second)
		was := count(f.r.DNSCounts())
		if _, err := u.Write(row.q(t, uint16(i))); err != nil {
			t.Fatal(err)
		}
		testutil.Eventually(t, within, row.what+" counted", func() bool { return count(f.r.DNSCounts()) == was+1 })
	}
	after := f.r.DNSCounts()
	if after.Refused-before.Refused != 7 || after.Dropped-before.Dropped != 6 {
		t.Fatalf("sums: from %+v to %+v", before, after)
	}
	if got := f.log.String(); got != logBefore {
		t.Fatalf("the log grew:\n%s", strings.TrimPrefix(got, logBefore))
	}
}

// Proves SPEC §8: with nothing configured the responder's limits are twenty answers a second for each source over UDP and over TCP, each counted for at most 4096 sources, a hundred full UDP answers a second in all, 256 TCP connections and four from one source, each closed if its first question has not come within a second, and after five seconds or eight questions; no limit may be negative.
func TestDNSLimitsOf(t *testing.T) {
	lim, err := dnsLimitsOf(Config{})
	want := dnsLimits{rate: 20, rateSources: 4096, answerBudget: 100, maxTCP: 256, maxTCPPerSource: 4, tcpQs: 8, tcpFirst: time.Second, tcpLife: 5 * time.Second}
	if err != nil || lim != want {
		t.Fatalf("defaults %+v %v, want %+v", lim, err, want)
	}
	if maxDNSMessage != 512 {
		t.Fatal("the bound on an answer is not 512 bytes")
	}
	for _, cfg := range []Config{{DNSRate: -1}, {DNSRateSources: -1}, {DNSMaxTCP: -1}, {DNSMaxTCPPerSource: -1}, {DNSTCPQuestions: -1}, {DNSTCPLife: -time.Second}, {DNSAnswerBudget: -1}, {DNSTCPFirst: -time.Second}} {
		if _, err := dnsLimitsOf(cfg); err == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
}

// isChallengeName reports whether name, in the library's spelling, is
// "_acme-challenge.<label>.<zone>." for one valid label, in any letter case.
// It is written apart from dnsanswer's own test, so that the fuzz test checks
// the rule rather than repeats it.
func isChallengeName(name string) bool {
	labels := dns.SplitDomainName(name)
	zl := dns.SplitDomainName(zone)
	if len(labels) != 2+len(zl) || !strings.EqualFold(labels[0], "_acme-challenge") {
		return false
	}
	for i, l := range zl {
		if !strings.EqualFold(labels[2+i], l) {
			return false
		}
	}
	l, err := names.FromHandshake(labels[1])
	return err == nil && !strings.Contains(l.String(), ".")
}

// sitesChallengeName is the challenge name of the wildcard portal "sites".
const sitesChallengeName = "_acme-challenge.sites." + zone + "."

// fuzzHeld are the values of fuzzResponder's machines: alpha, whose grant
// holds the wildcard "w", four; beta, whose grant holds the wildcard portal
// "sites", one.
func fuzzHeld(holder string) []string {
	if holder == "alpha" {
		return []string{challengeValue(1), challengeValue(2), challengeValue(3), challengeValue(4)}
	}
	return []string{challengeValue(5)}
}

// fuzzResponder is a responder for a file built as red builds one, in which
// alpha holds the wildcard "w" and beta the wildcard portal "sites", each
// with its values in fuzzHeld; its sources have one answer a second each
// over UDP and over TCP, so that a second message over either meets the
// rate.
func fuzzResponder(tb testing.TB, alpha, beta *testPortal) *dnsResponder {
	f := newFile(pushedOf(
		wildGrantOf(alpha, 1, 1000, 2000, "w", nil, "a.w."+zone),
		wildGrantOf(beta, 1, 1000, 2000, "", []string{"sites"}, "home."+zone),
	), zone)
	byKey := map[signed.PublicKey][]string{alpha.pub: fuzzHeld("alpha"), beta.pub: fuzzHeld("beta")}
	return &dnsResponder{
		values: func(name string) []string {
			var vs []string
			for _, key := range f.challenges[name] {
				vs = append(vs, byKey[key]...)
			}
			return vs
		},
		nameServer: nsServer,
		udpRate:    newHeldRateTable(1, 16),
		tcpRate:    newRateTable(1, 16),
		budget:     newAnswerBudget(100),
		clock:      testutil.NewClock(time.Unix(1_800_000_000, 0)),
		counts:     &dnsCounts{},
	}
}

// Proves SPEC §8: whatever bytes reach the responder, it never panics, never answers a response, never answers with more than 512 bytes, never answers a refusal, a truncation or another name with records or in more bytes than the question, never answers at a challenge name without values in more bytes than the question and ApexGain, never offers recursion or EDNS, and counts every message once.
//
// Proves SPEC §8 ("Proposed for phase P"): with a machine wildcard and a wildcard portal held, the responder answers values only at a held label's challenge name, and only those of the machine that holds that label (P-C8).
func FuzzDNSResponder(f *testing.F) {
	for _, row := range dnsRows() {
		f.Add(row.q(f, 1))
	}
	f.Add([]byte{})
	f.Add(make([]byte, 12))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x00, 0, 16, 0, 1})
	f.Add(rawQuestion(f, 1, sitesChallengeName, dns.TypeTXT))
	alpha, beta := newPortal(f, "alpha"), newPortal(f, "beta")
	f.Fuzz(func(t *testing.T, pkt []byte) {
		r := fuzzResponder(t, alpha, beta)
		src := netip.MustParsePrefix("192.0.2.1/32")
		for i, tcp := range []bool{false, false, true, true} {
			reply, closeConn := r.answer(src, pkt, tcp)
			if got := r.counts.load(); got.Answered+got.Refused+got.Dropped+got.Truncated+got.OverBudget+got.TCPOverRate != uint64(i+1) {
				t.Fatalf("counts %+v after %d messages", got, i+1)
			}
			if reply == nil {
				if !closeConn {
					t.Fatal("no reply, and the connection kept")
				}
				continue
			}
			if len(pkt) >= 3 && pkt[2]&0x80 != 0 {
				t.Fatal("a response was answered")
			}
			if len(reply) > maxDNSMessage {
				t.Fatalf("%d bytes", len(reply))
			}
			a := new(dns.Msg)
			if err := a.Unpack(reply); err != nil {
				t.Fatalf("the answer does not parse: %v", err)
			}
			if !a.Response || a.RecursionAvailable || len(a.Extra) != 0 {
				t.Fatalf("answer %v", a.MsgHdr)
			}
			atApex := a.Rcode == dns.RcodeSuccess && !a.Truncated && len(a.Question) == 1 && isChallengeName(a.Question[0].Name)
			// A refusal, a truncated answer and anything not at a challenge
			// name: no records, never longer than the message.
			if !atApex {
				if len(a.Answer)+len(a.Ns) != 0 || len(reply) > len(pkt) {
					t.Fatalf("%d bytes and records %v %v to a message of %d, not at a challenge name", len(reply), a.Answer, a.Ns, len(pkt))
				}
				continue
			}
			// At a challenge name: no longer than the message and the SOA,
			// unless it carries values.
			// Values only at a held wildcard's challenge name, and only those
			// of the machine that holds that label ("Proposed for phase P",
			// P-C8).
			values := false
			for _, rr := range a.Answer {
				txt, ok := rr.(*dns.TXT)
				if !ok {
					continue
				}
				values = true
				var holder string
				switch {
				case strings.EqualFold(a.Question[0].Name, wildcardChallengeName):
					holder = "alpha"
				case strings.EqualFold(a.Question[0].Name, sitesChallengeName):
					holder = "beta"
				default:
					t.Fatalf("values at %q", a.Question[0].Name)
				}
				for _, v := range txt.Txt {
					if !slices.Contains(fuzzHeld(holder), v) {
						t.Fatalf("value %q at %q, not its holder's", v, a.Question[0].Name)
					}
				}
			}
			if !values && len(reply) > len(pkt)+dnsanswer.ApexGain(nsServer) {
				t.Fatalf("%d bytes to a message of %d at the challenge name", len(reply), len(pkt))
			}
			if len(a.Answer)+len(a.Ns) == 0 || (len(a.Ns) != 0 && (len(a.Ns) != 1 || len(a.Answer) != 0)) {
				t.Fatalf("at the challenge name: answer %v authority %v", a.Answer, a.Ns)
			}
		}
	})
}
