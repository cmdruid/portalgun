package red

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// The defaults of the connection limits (SPEC §11).
const (
	defaultMaxConns             = 2000
	defaultMaxPerSource         = 100
	defaultMaxPerPortal         = 1000
	defaultMaxPerName           = 200
	defaultMaxPerNameSource     = 20
	defaultMaxChallengesPerName = 8
)

// The TCP keep-alive of red's connections to browsers (SPEC §11, "Red's
// connections to browsers").
const (
	keepAliveIdle     = 60 * time.Second
	keepAliveInterval = 15 * time.Second
	keepAliveCount    = 4
)

// The reasons a limit refuses a connection. Each is a fixed word, safe to log.
const (
	limitTotal      = "total"
	limitSource     = "source"
	limitPortal     = "portal"
	limitName       = "name"
	limitNameSource = "name-source"
	limitChallenges = "challenges"
)

// challengeProto is the protocol a certificate-challenge handshake offers,
// alone (RFC 8737).
const challengeProto = "acme-tls/1"

// sourceOf returns the source a connection from a is counted under: the
// address itself for IPv4, its /64 for IPv6. An IPv4-mapped IPv6 address is
// its IPv4 address, and a zone is dropped. It returns false for an address
// that is not valid.
func sourceOf(a netip.Addr) (netip.Prefix, bool) {
	a = a.Unmap().WithZone("")
	switch {
	case a.Is4():
		return netip.PrefixFrom(a, 32), true
	case a.Is6():
		p, err := a.Prefix(64)
		return p, err == nil
	}
	return netip.Prefix{}, false
}

// limits are the most connections a limiter lets in.
type limits struct {
	total, perSource                              int
	perPortal, perName, perNameSource, challenges int
}

// nameSource is the key of the count of one name from one source.
type nameSource struct {
	name names.Name
	src  netip.Prefix
}

// limiter counts the connections red holds, by stage, against limits. All
// its logic is here and nothing in it touches the network, a disk or a
// clock. Its maps never keep a key whose count is zero.
type limiter struct {
	lim limits

	mu         sync.Mutex
	total      int
	source     map[netip.Prefix]int
	portal     map[signed.PublicKey]int
	name       map[names.Name]int
	nameSource map[nameSource]int
	challenge  map[names.Name]int
}

func newLimiter(lim limits) *limiter {
	return &limiter{
		lim:        lim,
		source:     make(map[netip.Prefix]int),
		portal:     make(map[signed.PublicKey]int),
		name:       make(map[names.Name]int),
		nameSource: make(map[nameSource]int),
		challenge:  make(map[names.Name]int),
	}
}

// The stages of a place after it has been routed.
const (
	routeNone = iota
	routeOrdinary
	routeChallenge
)

// place is what one connection holds in a limiter. It is used by one
// goroutine at a time; the limiter's mutex guards the counts.
type place struct {
	l      *limiter
	src    netip.Prefix
	conn   bool // counted in the total and its source's count
	route  int
	portal signed.PublicKey
	name   names.Name
}

func inc[K comparable](m map[K]int, k K) { m[k]++ }

func dec[K comparable](m map[K]int, k K) {
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}

// accept counts a new connection from src in the total and its source's
// count. It returns nil and the reason if either is full.
func (l *limiter) accept(src netip.Prefix) (*place, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.total >= l.lim.total:
		return nil, limitTotal
	case l.source[src] >= l.lim.perSource:
		return nil, limitSource
	}
	l.total++
	inc(l.source, src)
	return &place{l: l, src: src, conn: true}, ""
}

// enter counts the place's connection, whose hello asked for name held by
// portal, toward the portal's, the name's and the name-and-source's counts;
// or, for a challenge handshake, toward the name's count of challenge
// handshakes alone. It returns the reason if a count is full, and then
// counts nothing more. A place enters once; later calls do nothing.
func (p *place) enter(portal signed.PublicKey, name names.Name, challenge bool) string {
	if p.route != routeNone {
		return ""
	}
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if challenge {
		if l.challenge[name] >= l.lim.challenges {
			return limitChallenges
		}
		inc(l.challenge, name)
		p.route, p.portal, p.name = routeChallenge, portal, name
		return ""
	}
	ns := nameSource{name: name, src: p.src}
	switch {
	case l.portal[portal] >= l.lim.perPortal:
		return limitPortal
	case l.name[name] >= l.lim.perName:
		return limitName
	case l.nameSource[ns] >= l.lim.perNameSource:
		return limitNameSource
	}
	inc(l.portal, portal)
	inc(l.name, name)
	inc(l.nameSource, ns)
	p.route, p.portal, p.name = routeOrdinary, portal, name
	return ""
}

// leave gives back the place's share of the total and its source's count,
// as a tunnel does once it is up. It may be called more than once.
func (p *place) leave() {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	p.leaveLocked()
}

func (p *place) leaveLocked() {
	if !p.conn {
		return
	}
	p.conn = false
	p.l.total--
	dec(p.l.source, p.src)
}

// release gives back everything the place holds. It may be called more than
// once.
func (p *place) release() {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	p.leaveLocked()
	switch p.route {
	case routeChallenge:
		dec(l.challenge, p.name)
	case routeOrdinary:
		dec(l.portal, p.portal)
		dec(l.name, p.name)
		dec(l.nameSource, nameSource{name: p.name, src: p.src})
	}
	p.route = routeNone
}

// counts is a limiter's counts at one moment: the total, and how many keys
// each map holds.
type counts struct {
	total, sources, portals, names, nameSources, challenges int
}

func (l *limiter) counts() counts {
	l.mu.Lock()
	defer l.mu.Unlock()
	return counts{
		total: l.total, sources: len(l.source), portals: len(l.portal),
		names: len(l.name), nameSources: len(l.nameSource), challenges: len(l.challenge),
	}
}

// setKeepAlive sets the keep-alive of red's connections to browsers on conn,
// if it is a TCP connection. A failure leaves the connection as it is.
func setKeepAlive(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{
			Enable: true, Idle: keepAliveIdle, Interval: keepAliveInterval, Count: keepAliveCount,
		})
	}
}
