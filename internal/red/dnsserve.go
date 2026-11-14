package red

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/dnsanswer"
)

// The DNS listener faces the whole internet on port 53 (SPEC §8, "The
// responder's answers" and "The responder's limits"). What it guarantees:
//
//   - A message that is itself a response, an update or a notify, or that is
//     shorter than a header, longer than maxDNSMessage or not one the library
//     reads, gets nothing at all.
//   - Every other message gets one answer, at most maxDNSMessage bytes long
//     over UDP and TCP. A refusal, a truncated answer, and anything for a name
//     that is not a challenge name ("_acme-challenge.<label>.<zone>", for any
//     one valid label, held or not), is never longer than the question it
//     answers, byte for byte. An answer at a challenge name that carries no
//     value (an NS or SOA answer, or an empty answer with the SOA in its
//     authority section) is never longer than its question plus
//     dnsanswer.ApexGain of the name server: 46 bytes and the length of
//     tunnel.<zone>. A TXT answer with values is bounded by 512 bytes alone,
//     and is given only while values are held.
//   - Each source has DNSRate answers a second; beyond that, over UDP, a
//     truncated answer with no records, and over TCP the connection closed.
//   - Nothing of a message is logged: each is counted by what it got.

// DNSCounts is how many messages red's DNS listener has answered, refused
// and dropped, and how many it turned away for its limits, by reason, since
// red was made. Nothing of a single question is ever logged: these counts are
// its only account, so that a flood cannot rotate red's log away.
type DNSCounts struct {
	// Answered counts the questions given NOERROR, with or without a value.
	Answered uint64
	// Refused counts the questions given REFUSED, with no records: the sum
	// of the four below.
	Refused uint64
	// RefusedName: a name that is not a challenge name directly under the
	// zone, or one below it. RefusedClass: a class other than IN. RefusedType: ANY, a
	// zone transfer or another meta type (dnsanswer.Meta). RefusedForm: not
	// one question in an ordinary query: another opcode, no question or
	// more than one, or records in the answer or authority section.
	RefusedName, RefusedClass, RefusedType, RefusedForm uint64
	// Dropped counts the messages given nothing at all: the sum of the three
	// below.
	Dropped uint64
	// DroppedResponse: a message that is itself a response. DroppedUpdate:
	// an update or a notify. DroppedMalformed: shorter than a header, longer
	// than 512 bytes, not a message the library reads, from no usable
	// address, or one whose answer would break the bound on its length.
	DroppedResponse, DroppedUpdate, DroppedMalformed uint64
	// Truncated counts UDP questions over their source's rate, each given a
	// truncated answer with no records.
	Truncated uint64
	// TCPOverRate counts TCP connections closed, with nothing more sent, for
	// a question over its source's rate.
	TCPOverRate uint64
	// TCPFull and TCPSourceFull count TCP connections closed with nothing
	// sent because the listener held its most connections, in all or from
	// that source.
	TCPFull, TCPSourceFull uint64
}

// dnsReason is one of the counts of DNSCounts.
type dnsReason int

const (
	dnsAnswered dnsReason = iota
	dnsRefusedName
	dnsRefusedClass
	dnsRefusedType
	dnsRefusedForm
	dnsDroppedResponse
	dnsDroppedUpdate
	dnsDroppedMalformed
	dnsTruncated
	dnsTCPOverRate
	dnsTCPFull
	dnsTCPSourceFull
	dnsReasons
)

// dnsCounts holds the counts of the listener.
type dnsCounts struct {
	n [dnsReasons]atomic.Uint64
}

func (c *dnsCounts) add(r dnsReason) { c.n[r].Add(1) }

func (c *dnsCounts) load() DNSCounts {
	d := DNSCounts{
		Answered:         c.n[dnsAnswered].Load(),
		RefusedName:      c.n[dnsRefusedName].Load(),
		RefusedClass:     c.n[dnsRefusedClass].Load(),
		RefusedType:      c.n[dnsRefusedType].Load(),
		RefusedForm:      c.n[dnsRefusedForm].Load(),
		DroppedResponse:  c.n[dnsDroppedResponse].Load(),
		DroppedUpdate:    c.n[dnsDroppedUpdate].Load(),
		DroppedMalformed: c.n[dnsDroppedMalformed].Load(),
		Truncated:        c.n[dnsTruncated].Load(),
		TCPOverRate:      c.n[dnsTCPOverRate].Load(),
		TCPFull:          c.n[dnsTCPFull].Load(),
		TCPSourceFull:    c.n[dnsTCPSourceFull].Load(),
	}
	d.Refused = d.RefusedName + d.RefusedClass + d.RefusedType + d.RefusedForm
	d.Dropped = d.DroppedResponse + d.DroppedUpdate + d.DroppedMalformed
	return d
}

// dnsHeaderLen is the length of a DNS message's header.
const dnsHeaderLen = 12

// readQuestion reads one message from the network, of any length, and
// returns it, or nil and the reason it gets no answer at all: it is not
// between a header's length and maxDNSMessage, it is a response, an update
// or a notify, or the library cannot read it. The bytes are hostile; nothing
// of them is logged.
func readQuestion(pkt []byte) (*dns.Msg, dnsReason) {
	if len(pkt) < dnsHeaderLen || len(pkt) > maxDNSMessage {
		return nil, dnsDroppedMalformed
	}
	if pkt[2]&0x80 != 0 { // QR: an answer is never answered
		return nil, dnsDroppedResponse
	}
	switch int(pkt[2]>>3) & 0xF {
	case dns.OpcodeUpdate, dns.OpcodeNotify:
		return nil, dnsDroppedUpdate
	}
	m := new(dns.Msg)
	if m.Unpack(pkt) != nil {
		return nil, dnsDroppedMalformed
	}
	return m, 0
}

// replyTo returns the answer to q by the rule of package dnsanswer, and its
// count. Red does recursion for nobody: recursion is never offered, and the
// question's RD bit, copied back as the protocol asks, changes nothing else.
// EDNS is not spoken: an OPT record in the question is ignored, and no answer
// carries one, so that a resolver takes red for a server without EDNS and
// expects no more than 512 bytes over UDP.
//
// It returns, too, the most bytes the packed answer may hold: the question's
// length for a refusal, that plus dnsanswer.ApexGain for an answer at a
// challenge name with no value, and maxDNSMessage for one with values.
func replyTo(q *dns.Msg, qlen int, held func() dnsanswer.Held, nameServer string) (*dns.Msg, dnsReason, int) {
	m := new(dns.Msg)
	m.SetReply(q)
	m.RecursionAvailable = false
	m.Rcode = dns.RcodeRefused
	if q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 || len(q.Answer) != 0 || len(q.Ns) != 0 {
		return m, dnsRefusedForm, qlen
	}
	qq := q.Question[0]
	switch {
	case qq.Qclass != dns.ClassINET:
		return m, dnsRefusedClass, qlen
	case dnsanswer.Meta(qq.Qtype):
		return m, dnsRefusedType, qlen
	}
	r := dnsanswer.Answer(qq, held(), nameServer)
	if r.Rcode != dns.RcodeSuccess {
		return m, dnsRefusedName, qlen
	}
	m.Rcode = r.Rcode
	m.Authoritative = true
	m.Answer, m.Ns = r.Answer, r.Authority
	limit := qlen + dnsanswer.ApexGain(nameServer)
	if hasTXT(r.Answer) {
		limit = maxDNSMessage
	}
	return m, dnsAnswered, limit
}

// hasTXT reports whether rrs holds a TXT record: a value.
func hasTXT(rrs []dns.RR) bool {
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeTXT {
			return true
		}
	}
	return false
}

// packBounded packs m within the bounds above: at most limit bytes, which
// replyTo gives, and never more than maxDNSMessage. An answer with values
// that is too long is truncated (TC set) to fit. It returns nil if m cannot be
// packed within them, and then nothing is sent.
func packBounded(m *dns.Msg, limit int) []byte {
	limit = min(limit, maxDNSMessage)
	m.Compress = true
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	if len(b) > maxDNSMessage {
		m.Truncate(maxDNSMessage)
		if b, err = m.Pack(); err != nil {
			return nil
		}
	}
	if len(b) > limit {
		return nil
	}
	return b
}

// dnsResponder decides what one message gets. It holds no socket, so that a
// test hands it bytes as the network would.
type dnsResponder struct {
	held func() dnsanswer.Held
	// nameServer is "tunnel.<zone>.", in lower case: the name server of
	// every challenge name.
	nameServer string
	rate       *rateTable
	clock      clock.Clock
	counts     *dnsCounts
}

// answer returns the bytes to send back for the message pkt from src, or nil
// for nothing; and, for TCP, whether the connection must be closed. A message
// that gets no answer, and over TCP a question over its source's rate, close
// the connection. Over UDP a question over its source's rate gets a
// truncated answer with no records, no longer than the question, which sends
// a real resolver to TCP. Every message is counted by what it got.
func (r *dnsResponder) answer(src netip.Prefix, pkt []byte, tcp bool) (reply []byte, closeConn bool) {
	q, why := readQuestion(pkt)
	if q == nil {
		r.counts.add(why)
		return nil, true
	}
	var m *dns.Msg
	limit := len(pkt)
	if r.rate.allow(src, r.clock.Elapsed()) {
		m, why, limit = replyTo(q, len(pkt), r.held, r.nameServer)
	} else {
		if tcp {
			r.counts.add(dnsTCPOverRate)
			return nil, true
		}
		m = new(dns.Msg)
		m.SetReply(q)
		m.Truncated = true
		why = dnsTruncated
	}
	b := packBounded(m, limit)
	if b == nil {
		r.counts.add(dnsDroppedMalformed)
		return nil, true
	}
	r.counts.add(why)
	return b, false
}

// dnsPoll is how often a TCP connection that waits for a question looks at
// red's clock to see whether its life is over. It paces the looking only:
// the life is measured by red's clock.
const dnsPoll = 100 * time.Millisecond

// dnsListener is the DNS listener while it runs: one UDP socket and one TCP
// listener on exactly one address.
type dnsListener struct {
	addr   string
	resp   *dnsResponder
	lim    dnsLimits
	gate   *tcpGate
	clock  clock.Clock
	counts *dnsCounts

	pc *net.UDPConn
	ln net.Listener
	wg sync.WaitGroup

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
}

// newDNSListener binds addr for UDP and TCP and starts answering on both with
// resp, held to lim. If addr's port is 0, the system picks one that is free
// for both.
func newDNSListener(addr string, resp *dnsResponder, lim dnsLimits) (*dnsListener, error) {
	var (
		pc  net.PacketConn
		ln  net.Listener
		err error
	)
	for range 20 {
		pc, err = net.ListenPacket("udp", addr)
		if err != nil {
			return nil, err
		}
		ln, err = net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			break
		}
		_ = pc.Close()
		if _, port, _ := net.SplitHostPort(addr); port != "0" {
			return nil, err
		}
	}
	if err != nil {
		return nil, err
	}
	l := &dnsListener{
		addr: pc.LocalAddr().String(), resp: resp, lim: lim, clock: resp.clock, counts: resp.counts,
		gate: newTCPGate(lim.maxTCP, lim.maxTCPPerSource),
		pc:   pc.(*net.UDPConn), ln: ln, conns: make(map[net.Conn]struct{}),
	}
	l.wg.Add(2)
	go l.serveUDP()
	go l.serveTCP()
	return l, nil
}

// stop closes the sockets and every TCP connection, and returns once
// everything the listener started has ended.
func (l *dnsListener) stop() {
	l.mu.Lock()
	l.closed = true
	for c := range l.conns {
		_ = c.Close()
	}
	l.mu.Unlock()
	_ = l.pc.Close()
	_ = l.ln.Close()
	l.wg.Wait()
}

func (l *dnsListener) serveUDP() {
	defer l.wg.Done()
	// One byte more than the longest question: a longer datagram arrives cut
	// to this length, and readQuestion drops it as too long.
	buf := make([]byte, maxDNSMessage+1)
	for {
		n, from, err := l.pc.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		src, ok := sourceOf(from.Addr())
		if !ok || from.Port() == 0 {
			l.counts.add(dnsDroppedMalformed)
			continue
		}
		if reply, _ := l.resp.answer(src, buf[:n], false); reply != nil {
			_, _ = l.pc.WriteToUDPAddrPort(reply, from)
		}
	}
}

func (l *dnsListener) serveTCP() {
	defer l.wg.Done()
	var backoff time.Duration
	for {
		c, err := l.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of descriptors and the like: wait a little and go on.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			t := time.NewTimer(backoff)
			<-t.C
			continue
		}
		backoff = 0
		src, ok := netip.Prefix{}, false
		if ta, isTCP := c.RemoteAddr().(*net.TCPAddr); isTCP {
			src, ok = sourceOf(ta.AddrPort().Addr())
		}
		if !ok {
			l.counts.add(dnsDroppedMalformed)
			_ = c.Close()
			continue
		}
		start := l.clock.Elapsed()
		switch l.gate.enter(src) {
		case tcpFull:
			l.counts.add(dnsTCPFull)
			_ = c.Close()
			continue
		case tcpSourceFull:
			l.counts.add(dnsTCPSourceFull)
			_ = c.Close()
			continue
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			l.gate.leave(src)
			_ = c.Close()
			continue
		}
		l.conns[c] = struct{}{}
		l.wg.Add(1)
		l.mu.Unlock()
		go l.serveConn(c, src, start)
	}
}

// serveConn answers the questions of one TCP connection, each a message
// after its length in two bytes, until lim.tcpQs have been read or
// lim.tcpLife has passed by red's clock since it was accepted, whichever
// comes first, or a message gets no answer, or one is over its source's
// rate. Then it closes the connection. start is when it was accepted.
func (l *dnsListener) serveConn(c net.Conn, src netip.Prefix, start time.Duration) {
	defer l.wg.Done()
	defer func() {
		l.mu.Lock()
		delete(l.conns, c)
		l.mu.Unlock()
		_ = c.Close()
		l.gate.leave(src)
	}()
	left := func() time.Duration { return l.lim.tcpLife - (l.clock.Elapsed() - start) }
	buf := make([]byte, 2+maxDNSMessage)
	for range l.lim.tcpQs {
		if !l.readFull(c, buf[:2], left) {
			return
		}
		n := int(binary.BigEndian.Uint16(buf))
		if n < dnsHeaderLen || n > maxDNSMessage {
			l.counts.add(dnsDroppedMalformed)
			return
		}
		if !l.readFull(c, buf[2:2+n], left) {
			return
		}
		reply, closeConn := l.resp.answer(src, buf[2:2+n], true)
		if reply != nil {
			d := left()
			if d <= 0 {
				return
			}
			out := make([]byte, 2+len(reply))
			binary.BigEndian.PutUint16(out, uint16(len(reply)))
			copy(out[2:], reply)
			_ = c.SetWriteDeadline(time.Now().Add(d))
			if _, err := c.Write(out); err != nil {
				return
			}
		}
		if closeConn {
			return
		}
	}
}

// readFull fills b from c, and reports false if c ends or fails first, or if
// the connection's life, as left reports it, is over.
func (l *dnsListener) readFull(c net.Conn, b []byte, left func() time.Duration) bool {
	for got := 0; got < len(b); {
		d := left()
		if d <= 0 {
			return false
		}
		_ = c.SetReadDeadline(time.Now().Add(min(d, dnsPoll)))
		n, err := c.Read(b[got:])
		got += n
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return false
		}
	}
	return true
}

// syncDNS opens the DNS listener while red is serving, whatever its grants
// hold, and closes it when red stops: the delegation of a challenge name is
// answered before any grant holds its wildcard, so that it can be verified.
// Without an address in the configuration nothing is opened, and the first
// file with a wildcard served is logged once as one whose wildcards cannot
// get certificates.
func (s *state) syncDNS() {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	s.mu.Lock()
	want := s.serving > 0 && s.file != nil
	wildcard := want && s.file.anyWildcard()
	s.mu.Unlock()
	if s.cfg.DNSAddr == "" {
		if wildcard && !s.noDNSLogged {
			s.noDNSLogged = true
			s.log.Warn("no DNS address given, so wildcards cannot get certificates")
		}
		return
	}
	switch {
	case want && s.dns == nil:
		resp := &dnsResponder{
			held: s.heldChallenges, nameServer: dns.Fqdn(strings.ToLower(s.cfg.TunnelName.String())),
			rate: s.dnsRate, clock: s.cfg.Clock, counts: &s.dnsCounts,
		}
		l, err := newDNSListener(s.cfg.DNSAddr, resp, s.dnsLim)
		if err != nil {
			s.log.Error("the DNS listener could not be opened")
			return
		}
		s.dns = l
		s.log.Info("DNS listener open")
	case !want && s.dns != nil:
		s.dns.stop()
		s.dns = nil
		s.log.Info("DNS listener closed")
	}
}

// dnsAddr is DNSAddr.
func (s *state) dnsAddr() string {
	s.dnsMu.Lock()
	defer s.dnsMu.Unlock()
	if s.dns == nil {
		return ""
	}
	return s.dns.addr
}
