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
	defaultDNSMaxTCP          = 64
	defaultDNSMaxTCPPerSource = 4
	defaultDNSTCPQuestions    = 8
	defaultDNSTCPLife         = 5 * time.Second
)

// dnsRateWindow is the time over which DNSRate is counted.
const dnsRateWindow = time.Second

// maxDNSMessage is the longest question the listener reads, over UDP and TCP,
// and the longest answer it sends (SPEC §8: no answer longer than 512 bytes).
// A question is a header, one name of at most 255 bytes and four bytes more,
// and perhaps an OPT record: it fits with room to spare.
const maxDNSMessage = 512

// dnsLimits are the DNS listener's limits, each set.
type dnsLimits struct {
	rate, rateSources              int
	maxTCP, maxTCPPerSource, tcpQs int
	tcpLife                        time.Duration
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
	switch {
	case cfg.DNSTCPLife < 0:
		return dnsLimits{}, errors.New("red: config has a negative DNS limit")
	case cfg.DNSTCPLife == 0:
		lim.tcpLife = defaultDNSTCPLife
	default:
		lim.tcpLife = cfg.DNSTCPLife
	}
	return lim, nil
}

// rateTable counts the questions each source has had answered in its
// current window of dnsRateWindow, for at most max sources. When it is full,
// the source heard from least recently is forgotten for a new one, so that a
// flood of forged sources can neither grow it nor keep a real source from
// being counted afresh. Nothing in it touches a clock: the caller gives the
// time, from red's clock.
type rateTable struct {
	per, max int

	mu    sync.Mutex
	order list.List // *rateEntry, least recently heard first
	of    map[netip.Prefix]*list.Element
}

type rateEntry struct {
	src   netip.Prefix
	start time.Duration // when its window began
	n     int           // questions answered in it
}

func newRateTable(per, max int) *rateTable {
	return &rateTable{per: per, max: max, of: make(map[netip.Prefix]*list.Element)}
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
		if now-e.start >= dnsRateWindow || now < e.start {
			e.start, e.n = now, 0
		}
		if e.n >= t.per {
			return false
		}
		e.n++
		return true
	}
	if len(t.of) >= t.max {
		old := t.order.Front()
		delete(t.of, old.Value.(*rateEntry).src)
		t.order.Remove(old)
	}
	t.of[src] = t.order.PushBack(&rateEntry{src: src, start: now, n: 1})
	return true
}

// len returns how many sources the table holds.
func (t *rateTable) len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.of)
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
