package red

import (
	"container/list"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// The defaults of the connection limits (SPEC §11). A source's share of a
// name's challenge places is three, not two: an authority that validates
// from several perspectives at once may do so from one address (the test
// authority does three from loopback), and two would evict its own.
const (
	defaultMaxConns                     = 2000
	defaultMaxPerSource                 = 100
	defaultMaxPerPortal                 = 1000
	defaultMaxPerName                   = 200
	defaultMaxPerNameSource             = 20
	defaultMaxChallengesPerName         = 8
	defaultMaxChallengesPerNameSource   = 3
	defaultReserve                      = 200
	defaultMaxWaitingPerSource          = 8
	defaultMaxTunnelHandshakes          = 64
	defaultMaxTunnelHandshakesPerSource = 4
)

// The limits of the CONNECT relay on port 80 ("Proposed for phase P", D-12;
// relay.go), sized from what a certificate order needs, generously. An order
// through certmagic is a few dozen HTTPS requests (directory, nonce, order,
// one authorization and challenge per name, polls a few seconds apart,
// finalize with a CSR of about 1 kB, the chain of about 5 kB, renewal
// information) of at most a few kB each, on one or a few connections Go's
// transport keeps alive; a connection lasts as long as one credential, one
// minute, plus the transport's idle time. The assumption: one machine's
// order sends and receives well under 100 kB in all, over under a minute
// of polls, on at most two connections at once (two accounts: the
// machine's own and the wildcard's).
const (
	// relayPort is the one port a relay goes to.
	relayPort = 443
	// relayMaxOpenPerMachine relays of one machine at once: twice the two
	// accounts' needs. relayMaxOpen in all: 16 machines at their most.
	// Descriptors: each relay holds its port-80 connection, already among
	// port 80's 200 (defaultRedirectMaxConns, 10 a source), and one
	// connection out, so at most 64 more than port 80 holds today; with
	// red's tunnels and browsers that stays far below LimitNOFILE=8192.
	// Memory: two copy buffers of relayBuffer, 64 KiB a relay, 4 MiB at
	// most, beside the kernel's socket buffers.
	relayMaxOpenPerMachine = 4
	relayMaxOpen           = 64
	// relayBurst relays may be opened by one machine at once, and then one
	// every relayEvery, so 64 in any hour: a credential lasts a minute, so
	// an order of under a minute on two accounts opens a handful, and a
	// failing client retrying with certmagic's backoff (from a minute
	// upward) stays under it.
	relayBurst = 64
	relayEvery = time.Hour / relayBurst // 56.25 s
	// relayMinuteSlack is the most minutes a credential's minute may be from
	// red's: 5, the 300 s of blue's clockSlack. It is checked before the
	// one signature check of a request (relayAdmit says what those cost).
	relayMinuteSlack = 5
	// relaySeenPerMachine nonces are kept for one machine, relaySeenMax in
	// all (relaySeen): a nonce is kept for the eleven minutes its
	// credential's minute can pass, and a machine is taken at most 64 + 12
	// relays in eleven minutes (relayBurst, relayEvery), so twice that is
	// room for a client that retries; 32 such machines at once in all.
	// Memory: some 64 bytes a nonce, 256 KiB at most.
	relaySeenPerMachine = 128
	relaySeenMax        = 4096
	// relayDialTimeout is how long the resolution and the connect together
	// may take.
	relayDialTimeout = 10 * time.Second
	// relayIdle is how long a relay may carry no byte either way: the
	// transport's polls come seconds apart, and a connection it keeps idle
	// longer is dialled again.
	relayIdle = 60 * time.Second
	// relayLife is the longest a relay lives: ten times an order's minute.
	relayLife = 10 * time.Minute
	// relayMaxBytes is the most bytes a relay carries each way: forty times
	// the 100 kB assumed of a whole order.
	relayMaxBytes = 4 << 20
	// relayBuffer is the size of each of a relay's two copy buffers.
	relayBuffer = 32 << 10
	// relayLogEvery is the least measured time between two lines logged for
	// refused relays, in all.
	relayLogEvery = time.Minute
)

// The TCP keep-alive of red's connections to browsers (SPEC §11, "Red's
// connections to browsers").
const (
	keepAliveIdle     = 60 * time.Second
	keepAliveInterval = 15 * time.Second
	keepAliveCount    = 4
)

// The reasons a limit refuses or evicts a connection. Each is a fixed word,
// safe to log.
const (
	limitTotal      = "total"
	limitSource     = "source"
	limitPortal     = "portal"
	limitName       = "name"
	limitNameSource = "name-source"
	// The limits whose being full evicts the oldest connection rather than
	// refusing the new one.
	limitChallenges             = "challenges"
	limitChallengesSource       = "challenges-source"
	limitWaitingSource          = "waiting-source"
	limitTunnelHandshakes       = "tunnel-handshakes"
	limitTunnelHandshakesSource = "tunnel-handshakes-source"
	// The words of the log line of a connection closed for a newer one.
	evictedWaiting   = "evicted-waiting"
	evictedHandshake = "evicted-tunnel-handshake"
	evictedChallenge = "evicted-challenge"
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
	// challengesPerSource is how many of a name's challenge places one
	// source may hold.
	challengesPerSource int
	// reserve is how far short of total browsers' connections stop, so
	// that there is always room to wait in.
	reserve             int
	waitingPerSource    int
	handshakes          int
	handshakesPerSource int
}

// limitsOf returns the limits of cfg, each zero replaced by its default. It
// refuses a negative limit, and a reserve that is not smaller than the
// total.
func limitsOf(cfg Config) (limits, error) {
	lim := limits{}
	for _, l := range []struct {
		dst *int
		v   int
		def int
	}{
		{&lim.total, cfg.MaxConns, defaultMaxConns},
		{&lim.perSource, cfg.MaxPerSource, defaultMaxPerSource},
		{&lim.perPortal, cfg.MaxPerPortal, defaultMaxPerPortal},
		{&lim.perName, cfg.MaxPerName, defaultMaxPerName},
		{&lim.perNameSource, cfg.MaxPerNameSource, defaultMaxPerNameSource},
		{&lim.challenges, cfg.MaxChallengesPerName, defaultMaxChallengesPerName},
		{&lim.challengesPerSource, cfg.MaxChallengesPerNameSource, defaultMaxChallengesPerNameSource},
		{&lim.reserve, cfg.Reserve, defaultReserve},
		{&lim.waitingPerSource, cfg.MaxWaitingPerSource, defaultMaxWaitingPerSource},
		{&lim.handshakes, cfg.MaxTunnelHandshakes, defaultMaxTunnelHandshakes},
		{&lim.handshakesPerSource, cfg.MaxTunnelHandshakesPerSource, defaultMaxTunnelHandshakesPerSource},
	} {
		switch {
		case l.v < 0:
			return limits{}, errors.New("red: config has a negative connection limit")
		case l.v == 0:
			*l.dst = l.def
		default:
			*l.dst = l.v
		}
	}
	if lim.reserve >= lim.total {
		return limits{}, errors.New("red: config's reserve is not smaller than its total of connections")
	}
	return lim, nil
}

// nameSource is the key of the count of one name from one source.
type nameSource struct {
	name names.Name
	src  netip.Prefix
}

// queue is a set of places in order of arrival, oldest first, as a whole and
// for each source. Adding a place, removing one and finding the oldest are
// cheap and need no clock. Its map keeps no source with no place.
type queue struct {
	all    list.List
	source map[netip.Prefix]*list.List
}

func (q *queue) init() { q.source = make(map[netip.Prefix]*list.List) }

func (q *queue) len() int { return q.all.Len() }

func (q *queue) sourceLen(src netip.Prefix) int {
	if l := q.source[src]; l != nil {
		return l.Len()
	}
	return 0
}

// push adds p as the newest.
func (q *queue) push(p *place) {
	p.inAll = q.all.PushBack(p)
	l := q.source[p.src]
	if l == nil {
		l = list.New()
		q.source[p.src] = l
	}
	p.inSource = l.PushBack(p)
}

// remove takes p out. p must be in q.
func (q *queue) remove(p *place) {
	q.all.Remove(p.inAll)
	l := q.source[p.src]
	l.Remove(p.inSource)
	if l.Len() == 0 {
		delete(q.source, p.src)
	}
	p.inAll, p.inSource = nil, nil
}

// oldest returns the oldest place of all, or nil.
func (q *queue) oldest() *place {
	if e := q.all.Front(); e != nil {
		return e.Value.(*place)
	}
	return nil
}

// oldestOf returns src's oldest place, or nil.
func (q *queue) oldestOf(src netip.Prefix) *place {
	if l := q.source[src]; l != nil {
		return l.Front().Value.(*place)
	}
	return nil
}

// limiter counts the connections red holds, by stage, against limits. All
// its logic is here and nothing in it touches the network, a disk or a
// clock: where a connection must be closed for a newer one, the limiter
// returns the handle its caller gave for it, and the caller closes it. Its
// maps never keep a key whose count is zero, nor its queues a place that has
// left the stage they hold.
//
// The stages (SPEC §11, "A full house"): a connection is waiting until its
// hello has been read; then it is a browser's connection (an ordinary one or
// a challenge handshake), or a tunnel in its handshake and then a tunnel
// that is up, which counts nowhere. Port 80's connections are held from
// accept to close, and count in the total and their source's count alone.
type limiter struct {
	lim limits

	mu         sync.Mutex
	total      int                  // waiting, browsers' and held connections
	browsers   int                  // browsers' connections, challenges included
	source     map[netip.Prefix]int // browsers' and held connections
	portal     map[signed.PublicKey]int
	name       map[names.Name]int
	nameSource map[nameSource]int
	// challenge holds each name's challenge handshakes in order of
	// arrival, as a whole and for each source.
	challenge  map[names.Name]*queue
	waiting    queue
	handshakes queue
}

func newLimiter(lim limits) *limiter {
	l := &limiter{
		lim:        lim,
		source:     make(map[netip.Prefix]int),
		portal:     make(map[signed.PublicKey]int),
		name:       make(map[names.Name]int),
		nameSource: make(map[nameSource]int),
		challenge:  make(map[names.Name]*queue),
	}
	l.waiting.init()
	l.handshakes.init()
	return l
}

// The stages of a place.
const (
	stageClosed    = iota // released, or evicted: it holds nothing
	stageHeld             // port 80: the total and its source's count
	stageWaiting          // the total and the waiting queue
	stageOrdinary         // the total, browsers, source, machine, name, name-source
	stageChallenge        // the total, browsers, source, the name's challenge queue
	stageHandshake        // the handshake queue alone
	stageUp               // nothing
)

// place is what one connection holds in a limiter. Its fields are guarded by
// the limiter's mutex, since an eviction changes them from another
// goroutine.
type place struct {
	l      *limiter
	src    netip.Prefix
	close  func() // the caller's handle: closes the connection
	stage  int
	portal signed.PublicKey
	name   names.Name

	inAll, inSource *list.Element // its place in a queue
}

// eviction is a connection a limiter took out for a newer one. The caller
// calls close, outside the limiter, and logs word and the limit that was
// full.
type eviction struct {
	close func()
	word  string // evictedWaiting, evictedHandshake or evictedChallenge
	full  string // the limit that was full
}

func inc[K comparable](m map[K]int, k K) { m[k]++ }

func dec[K comparable](m map[K]int, k K) {
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}

// accept counts a new connection from src in the total and its source's
// count, as port 80 does: if either is full, the new connection is refused,
// and accept returns nil and the reason.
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
	return &place{l: l, src: src, stage: stageHeld}, ""
}

// wait counts a new connection from src as waiting for its hello; closeConn
// is the handle that closes it. When src already has its most waiting, its
// oldest waiting place is evicted; when the total is then full, the oldest
// waiting place of all is. wait returns the new place and the evictions for
// the caller to carry out; or, when the total is full and nothing is
// waiting, nil and the reason.
func (l *limiter) wait(src netip.Prefix, closeConn func()) (*place, []eviction, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var ev []eviction
	if l.waiting.sourceLen(src) >= l.lim.waitingPerSource {
		if old := l.waiting.oldestOf(src); old != nil {
			l.dropWaitingLocked(old)
			ev = append(ev, eviction{close: old.close, word: evictedWaiting, full: limitWaitingSource})
		}
	}
	if l.total >= l.lim.total {
		old := l.waiting.oldest()
		if old == nil {
			return nil, ev, limitTotal
		}
		l.dropWaitingLocked(old)
		ev = append(ev, eviction{close: old.close, word: evictedWaiting, full: limitTotal})
	}
	p := &place{l: l, src: src, close: closeConn, stage: stageWaiting}
	l.total++
	l.waiting.push(p)
	return p, ev, ""
}

// dropWaitingLocked takes a waiting place out of everything it holds.
func (l *limiter) dropWaitingLocked(p *place) {
	l.waiting.remove(p)
	l.total--
	p.stage = stageClosed
}

// enter makes the waiting place, whose hello asked for name held by machine,
// a browser's connection. It counts it toward its source's count and the
// machine's, the name's and the name-and-source's counts; or, for a challenge
// handshake, toward its source's count and the name's challenge places. It
// returns the reason if browsers' connections already fill the total short
// of the reserve or if a count is full, and then counts nothing more: the
// place is still waiting. It returns false if the place is no longer
// waiting: it was evicted, and its eviction has been logged.
//
// A challenge handshake is never refused for its name's challenge places
// (SPEC §11): when its source already holds its most of them, that source's
// oldest for the name is evicted; when the name's are then full, the name's
// oldest is. enter returns the evictions for the caller to carry out.
func (p *place) enter(portal signed.PublicKey, name names.Name, challenge bool) ([]eviction, string, bool) {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if p.stage != stageWaiting {
		return nil, "", false
	}
	switch {
	case l.browsers >= l.lim.total-l.lim.reserve:
		return nil, limitTotal, true
	case l.source[p.src] >= l.lim.perSource:
		return nil, limitSource, true
	}
	var ev []eviction
	if challenge {
		q := l.challenge[name]
		if q == nil {
			q = &queue{}
			q.init()
			l.challenge[name] = q
		}
		if q.sourceLen(p.src) >= l.lim.challengesPerSource {
			if old := q.oldestOf(p.src); old != nil {
				l.dropChallengeLocked(old)
				ev = append(ev, eviction{close: old.close, word: evictedChallenge, full: limitChallengesSource})
			}
		}
		if q.len() >= l.lim.challenges {
			if old := q.oldest(); old != nil {
				l.dropChallengeLocked(old)
				ev = append(ev, eviction{close: old.close, word: evictedChallenge, full: limitChallenges})
			}
		}
		// The queue may have been emptied and dropped above.
		if l.challenge[name] == nil {
			l.challenge[name] = q
		}
		l.waiting.remove(p)
		p.stage = stageChallenge
		q.push(p)
	} else {
		ns := nameSource{name: name, src: p.src}
		switch {
		case l.portal[portal] >= l.lim.perPortal:
			return nil, limitPortal, true
		case l.name[name] >= l.lim.perName:
			return nil, limitName, true
		case l.nameSource[ns] >= l.lim.perNameSource:
			return nil, limitNameSource, true
		}
		inc(l.portal, portal)
		inc(l.name, name)
		inc(l.nameSource, ns)
		l.waiting.remove(p)
		p.stage = stageOrdinary
	}
	l.browsers++
	inc(l.source, p.src)
	p.portal, p.name = portal, name
	return ev, "", true
}

// dropChallengeLocked takes a challenge handshake out of everything it
// holds.
func (l *limiter) dropChallengeLocked(p *place) {
	q := l.challenge[p.name]
	q.remove(p)
	if q.len() == 0 {
		delete(l.challenge, p.name)
	}
	l.total--
	l.browsers--
	dec(l.source, p.src)
	p.stage = stageClosed
}

// handshake makes the waiting place a tunnel in its handshake: it leaves the
// total and joins the tunnel handshakes. When its source already has its
// most handshakes, that source's oldest is evicted; when the handshakes are
// then full, the oldest of all is. It returns the evictions for the caller to
// carry out, and false if the place is no longer waiting: it was evicted, and
// its eviction has been logged.
func (p *place) handshake() ([]eviction, bool) {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if p.stage != stageWaiting {
		return nil, false
	}
	l.waiting.remove(p)
	l.total--
	var ev []eviction
	if l.handshakes.sourceLen(p.src) >= l.lim.handshakesPerSource {
		if old := l.handshakes.oldestOf(p.src); old != nil {
			l.dropHandshakeLocked(old)
			ev = append(ev, eviction{close: old.close, word: evictedHandshake, full: limitTunnelHandshakesSource})
		}
	}
	if l.handshakes.len() >= l.lim.handshakes {
		if old := l.handshakes.oldest(); old != nil {
			l.dropHandshakeLocked(old)
			ev = append(ev, eviction{close: old.close, word: evictedHandshake, full: limitTunnelHandshakes})
		}
	}
	p.stage = stageHandshake
	l.handshakes.push(p)
	return ev, true
}

// dropHandshakeLocked takes a place in its handshake out of the handshakes.
func (l *limiter) dropHandshakeLocked(p *place) {
	l.handshakes.remove(p)
	p.stage = stageClosed
}

// leave marks the place's tunnel as up: it leaves the tunnel handshakes and
// counts nowhere. It may be called more than once, and does nothing to a
// place in any other stage.
func (p *place) leave() {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	if p.stage == stageHandshake {
		l.handshakes.remove(p)
		p.stage = stageUp
	}
}

// evicted reports whether the place was taken out for a newer one (or has
// been released).
func (p *place) evicted() bool {
	p.l.mu.Lock()
	defer p.l.mu.Unlock()
	return p.stage == stageClosed
}

// release gives back everything the place holds. It may be called more than
// once, and after the place was evicted, and then does nothing.
func (p *place) release() {
	l := p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	switch p.stage {
	case stageHeld:
		l.total--
		dec(l.source, p.src)
	case stageWaiting:
		l.dropWaitingLocked(p)
	case stageOrdinary:
		l.total--
		l.browsers--
		dec(l.source, p.src)
		dec(l.portal, p.portal)
		dec(l.name, p.name)
		dec(l.nameSource, nameSource{name: p.name, src: p.src})
	case stageChallenge:
		l.dropChallengeLocked(p)
	case stageHandshake:
		l.handshakes.remove(p)
	}
	p.stage = stageClosed
}

// counts is a limiter's counts at one moment: the total, the browsers'
// connections, the waiting ones and the tunnel handshakes, and how many keys
// each map holds.
type counts struct {
	total, browsers, sources, portals, names, nameSources, challenges int
	waiting, waitingSources, handshakes, handshakeSources             int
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
