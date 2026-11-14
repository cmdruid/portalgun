package red

import (
	"container/list"
	"errors"
	"net/netip"
	"sync"
	"time"
)

// The defaults of the DNS listener's limits (SPEC §8, "The responder's
// limits").
const (
	defaultDNSRate            = 20
	defaultDNSRateSources     = 4096
	defaultDNSAnswerBudget    = 100
	defaultDNSMaxTCP          = 256
	defaultDNSMaxTCPPerSource = 4
	defaultDNSTCPQuestions    = 8
	defaultDNSTCPFirst        = time.Second
	defaultDNSTCPLife         = 5 * time.Second
)

// tcpSourceBits is the prefix an IPv6 source of a TCP connection to the DNS
// listener is counted by, for the connections it holds and for its rate: a
// /48, the least a site is commonly given, so that one site's many /64s are
// one source. An IPv4 source is its address. UDP sources are counted as
// every other limit of red counts them (sourceOf): their addresses can be
// forged, so a wider prefix would only let a forger spend more real askers'
// shares at once.
const tcpSourceBits = 48

// tcpSourceOf returns the source a TCP connection to the DNS listener from a
// is counted under: the address for IPv4, its /48 for IPv6. It returns false
// for an address that is not valid.
func tcpSourceOf(a netip.Addr) (netip.Prefix, bool) {
	p, ok := sourceOf(a)
	if !ok || p.Addr().Is4() {
		return p, ok
	}
	p, err := p.Addr().Prefix(tcpSourceBits)
	return p, err == nil
}

// dnsRateWindow is the time over which DNSRate is counted.
const dnsRateWindow = time.Second

// maxDNSMessage is the longest question the listener reads, over UDP and TCP,
// and the longest answer it sends (SPEC §8: no answer longer than 512 bytes).
// A question is a header, one name of at most 255 bytes and four bytes more,
// and perhaps an OPT record: it fits with room to spare.
const maxDNSMessage = 512

// dnsLimits are the DNS listener's limits, each set.
type dnsLimits struct {
	rate, rateSources, answerBudget int
	maxTCP, maxTCPPerSource, tcpQs  int
	tcpFirst, tcpLife               time.Duration
}

// dnsLimitsOf returns the DNS limits of cfg, each zero replaced by its
// default. It refuses a negative limit.
func dnsLimitsOf(cfg Config) (dnsLimits, error) {
	lim := dnsLimits{}
	for _, l := range []struct {
		dst *int
		v   int
		def int
	}{
		{&lim.rate, cfg.DNSRate, defaultDNSRate},
		{&lim.rateSources, cfg.DNSRateSources, defaultDNSRateSources},
		{&lim.answerBudget, cfg.DNSAnswerBudget, defaultDNSAnswerBudget},
		{&lim.maxTCP, cfg.DNSMaxTCP, defaultDNSMaxTCP},
		{&lim.maxTCPPerSource, cfg.DNSMaxTCPPerSource, defaultDNSMaxTCPPerSource},
		{&lim.tcpQs, cfg.DNSTCPQuestions, defaultDNSTCPQuestions},
	} {
		switch {
		case l.v < 0:
			return dnsLimits{}, errors.New("red: config has a negative DNS limit")
		case l.v == 0:
			*l.dst = l.def
		default:
			*l.dst = l.v
		}
	}
	for _, l := range []struct {
		dst *time.Duration
		v   time.Duration
		def time.Duration
	}{
		{&lim.tcpFirst, cfg.DNSTCPFirst, defaultDNSTCPFirst},
		{&lim.tcpLife, cfg.DNSTCPLife, defaultDNSTCPLife},
	} {
		switch {
		case l.v < 0:
			return dnsLimits{}, errors.New("red: config has a negative DNS limit")
		case l.v == 0:
			*l.dst = l.def
		default:
			*l.dst = l.v
		}
	}
	return lim, nil
}

// rateTable counts the questions each source has had answered in its
// current window of dnsRateWindow, for at most max sources. When it is full,
// the source heard from least recently is forgotten for a new one, so that a
// flood of forged sources can neither grow it nor keep a real source from
// being counted afresh. Nothing in it touches a clock: the caller gives the
// time, from red's clock.
//
// A table whose sources can be forged (UDP) is made held: then forgetting a
// source must not give it a fresh window. A source new to a held table that
// is full, whose least recently heard source was heard within the last
// window, starts with its window spent: none of its questions is answered
// until a window has passed. A forger who cycles through more sources than
// the table holds, to have each victim forgotten between its questions, so
// gets each victim nothing; and a real source that arrives while the table is
// so pressed waits one window, or asks over TCP, whose table is apart.
type rateTable struct {
	per, max int
	held     bool

	mu    sync.Mutex
	order list.List // *rateEntry, least recently heard first
	of    map[netip.Prefix]*list.Element
}

type rateEntry struct {
	src   netip.Prefix
	start time.Duration // when its window began
	heard time.Duration // when it was last heard
	n     int           // questions answered in it
}

func newRateTable(per, max int) *rateTable {
	return &rateTable{per: per, max: max, of: make(map[netip.Prefix]*list.Element)}
}

// newHeldRateTable is newRateTable for sources that can be forged.
func newHeldRateTable(per, max int) *rateTable {
	t := newRateTable(per, max)
	t.held = true
	return t
}

// allow counts one question from src at now and reports whether it is
// within the rate: at most per in a window that begins with the first
// question after the last window ended.
func (t *rateTable) allow(src netip.Prefix, now time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if el := t.of[src]; el != nil {
		t.order.MoveToBack(el)
		e := el.Value.(*rateEntry)
		e.heard = now
		if now-e.start >= dnsRateWindow || now < e.start {
			e.start, e.n = now, 0
		}
		if e.n >= t.per {
			return false
		}
		e.n++
		return true
	}
	spent := false
	if len(t.of) >= t.max {
		old := t.order.Front()
		oe := old.Value.(*rateEntry)
		// Pressed: the source forgotten was heard within a window.
		spent = t.held && now-oe.heard < dnsRateWindow && now >= oe.heard
		delete(t.of, oe.src)
		t.order.Remove(old)
	}
	e := &rateEntry{src: src, start: now, heard: now, n: 1}
	if spent {
		e.n = t.per
	}
	t.of[src] = t.order.PushBack(e)
	return !spent
}

// len returns how many sources the table holds.
func (t *rateTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.of)
}

// answerBudget counts the full answers at a challenge name given over UDP to
// all sources together, in windows of dnsRateWindow: at most per in each.
// Over it a UDP question gets the truncated answer, so that the bytes red
// can be made to reflect at forged addresses are bounded in all, whatever
// the per-source table holds. The caller gives the time, from red's clock.
type answerBudget struct {
	per int

	mu    sync.Mutex
	start time.Duration
	n     int
}

func newAnswerBudget(per int) *answerBudget { return &answerBudget{per: per} }

// allow counts one full answer at now and reports whether it is within the
// budget.
func (b *answerBudget) allow(now time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now-b.start >= dnsRateWindow || now < b.start {
		b.start, b.n = now, 0
	}
	if b.n >= b.per {
		return false
	}
	b.n++
	return true
}

// The reasons a TCP connection to the DNS listener is closed at once.
const (
	tcpFull       = "dns-tcp-total"
	tcpSourceFull = "dns-tcp-source"
)

// tcpGate counts the DNS listener's TCP connections, in all and from each
// source. A connection beyond either limit is refused; nothing is evicted.
// Its map keeps no source with no connection.
type tcpGate struct {
	total, perSource int

	mu  sync.Mutex
	n   int
	src map[netip.Prefix]int
}

func newTCPGate(total, perSource int) *tcpGate {
	return &tcpGate{total: total, perSource: perSource, src: make(map[netip.Prefix]int)}
}

// enter counts a new connection from src, or returns the reason it is
// refused.
func (g *tcpGate) enter(src netip.Prefix) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.n >= g.total:
		return tcpFull
	case g.src[src] >= g.perSource:
		return tcpSourceFull
	}
	g.n++
	inc(g.src, src)
	return ""
}

// leave gives back a connection from src that enter counted.
func (g *tcpGate) leave(src netip.Prefix) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n--
	dec(g.src, src)
}

// counts returns the connections held, and how many sources hold them.
func (g *tcpGate) counts() (conns, sources int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.n, len(g.src)
}
