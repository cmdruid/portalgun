package blue

import (
	"context"
	"crypto/tls"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// servedAs is how a grant serves a name: whether it does, the port or
// socket, the state of its entry and its route (SPEC §6, "Proposed for
// phase P", P-B9). It is comparable with ==.
type servedAs struct {
	ok     bool
	port   int
	socket string
	access grant.Access
	route  routeAs
}

// routeAs is a route as servedAs compares it: whether there is one, its
// path, its methods joined by commas (a grant holds them ascending), and its
// largest body.
type routeAs struct {
	ok      bool
	path    string
	methods string
	maxBody int64
}

// servedAsIn returns how v serves n; a view without a grant serves nothing.
func servedAsIn(v view, n names.Name) servedAs {
	d, ok := v.lookup(n)
	if !ok {
		return servedAs{}
	}
	s := servedAs{ok: true, port: d.port, socket: d.socket, access: d.e.Access}
	if r := d.e.Route; r != nil {
		s.route = routeAs{ok: true, path: r.Path, methods: strings.Join(r.Methods, ","), maxBody: r.MaxBody}
	}
	return s
}

// stillServed is the rule for an open browser connection (SPEC §5,
// "reconnection and displacement"): a connection opened for n while it was
// served as was stays open only while what blue serves, v, serves n in the
// same way: the name is in it, with the same port or socket, state and
// route. A grant that removes the name, or changes its entry's port, socket,
// state or route (its path, methods or largest body: blue cannot judge a
// request already forwarded, or a WebSocket already upgraded, against a new
// route; SPEC §6, "Proposed for phase P", P-B9), or a grant in force that
// has expired (no grant), closes it.
func stillServed(was servedAs, v view, n names.Name) bool {
	return was.ok && servedAsIn(v, n) == was
}

// connRecord is what the registry keeps of one browser connection.
type connRecord struct {
	name     names.Name
	served   servedAs
	hijacked bool
	// sessions are the sessions of which the connection has carried a
	// request, at most maxConnSessions (SPEC §6: ending a session closes
	// the connections that were using it).
	sessions []link.ID
}

// maxConnSessions is the most sessions one connection may carry requests
// of. A browser sends one session's cookie; a connection that carries more
// than a few is closed rather than remembered without limit.
const maxConnSessions = 8

// seenResult is what the registry made of a session seen on a connection.
type seenResult int

const (
	// seenRecorded: the session is recorded on the connection.
	seenRecorded seenResult = iota
	// seenTooMany: the connection has carried as many sessions as it may;
	// it is forgotten, and the caller closes it.
	seenTooMany
	// seenGone: the connection is not in the registry: it is being closed.
	seenGone
)

// browserConns is the registry of one tunnel's open browser connections,
// by the name of their handshake, so that those of a name no longer served
// can be closed (sweep). A connection is added once its handshake is done,
// before the server has it, and removed when the server closes it or, for
// one the server gave up to a WebSocket (hijacked), when the handler that
// took it has returned, since the proxy closes it then.
//
// Registration and sweep are ordered by mu: each reads the grant in force
// while it holds mu. A grant is put in force before its sweep runs, so a
// connection registered before the sweep takes mu is looked at by it, and
// one registered after reads the new grant: none is recorded under a grant
// that a sweep has already passed.
//
// The registry also records the sessions each connection has carried a
// request of (see), so that the connections of an ended session can be
// closed (closeSessions). Its mu is taken before the machine's mu (blue's
// time is read under it) and so before lmu, and never while lmu is held.
type browserConns struct {
	mu    sync.Mutex
	conns map[*tls.Conn]connRecord
}

func newBrowserConns() *browserConns {
	return &browserConns{conns: make(map[*tls.Conn]connRecord)}
}

// add records c, opened for n, as what blue serves (current, read under mu)
// serves n at this moment. If it does not serve n, c is not recorded and
// add returns false: the caller closes it.
func (b *browserConns) add(c *tls.Conn, n names.Name, current func() view) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := servedAsIn(current(), n)
	if !s.ok {
		return false
	}
	b.conns[c] = connRecord{name: n, served: s}
	return true
}

// remove forgets c.
func (b *browserConns) remove(c *tls.Conn) {
	b.mu.Lock()
	delete(b.conns, c)
	b.mu.Unlock()
}

// hijack records that the server has given c up to a handler.
func (b *browserConns) hijack(c *tls.Conn) {
	b.mu.Lock()
	if r, ok := b.conns[c]; ok {
		r.hijacked = true
		b.conns[c] = r
	}
	b.mu.Unlock()
}

// handlerDone forgets c if it was hijacked: the handler that took it has
// returned, and the proxy has closed it.
func (b *browserConns) handlerDone(c *tls.Conn) {
	b.mu.Lock()
	if r, ok := b.conns[c]; ok && r.hijacked {
		delete(b.conns, c)
	}
	b.mu.Unlock()
}

// sweep closes every connection whose name what blue serves (current, read
// under mu) no longer serves as it did when the connection was opened
// (stillServed), and forgets it. It returns how many it closed.
func (b *browserConns) sweep(current func() view, log *slog.Logger) int {
	var gone []*tls.Conn
	var gonenames []names.Name
	b.mu.Lock()
	v := current()
	for c, r := range b.conns {
		if !stillServed(r.served, v, r.name) {
			gone = append(gone, c)
			gonenames = append(gonenames, r.name)
			delete(b.conns, c)
		}
	}
	b.mu.Unlock()
	for i, c := range gone {
		closeNow(c)
		log.Info("connection closed: its name is no longer served", "name", gonenames[i].String())
	}
	return len(gone)
}

// see records that c carried a request of session id.
func (b *browserConns) see(c *tls.Conn, id link.ID) seenResult {
	b.mu.Lock()
	defer b.mu.Unlock()
	r, ok := b.conns[c]
	if !ok {
		return seenGone
	}
	if slices.Contains(r.sessions, id) {
		return seenRecorded
	}
	if len(r.sessions) >= maxConnSessions {
		delete(b.conns, c)
		return seenTooMany
	}
	r.sessions = append(r.sessions, id)
	b.conns[c] = r
	return seenRecorded
}

// closeSessions closes at once, and forgets, every connection that carried
// a request of a session in ended, but spare, which may be nil; from spare
// those sessions are forgotten. It returns how many it closed.
func (b *browserConns) closeSessions(ended map[link.ID]bool, spare *tls.Conn, log *slog.Logger) int {
	var gone []*tls.Conn
	var gonenames []names.Name
	b.mu.Lock()
	for c, r := range b.conns {
		hit := slices.ContainsFunc(r.sessions, func(id link.ID) bool { return ended[id] })
		if !hit {
			continue
		}
		if c == spare {
			r.sessions = slices.DeleteFunc(r.sessions, func(id link.ID) bool { return ended[id] })
			b.conns[c] = r
			continue
		}
		gone = append(gone, c)
		gonenames = append(gonenames, r.name)
		delete(b.conns, c)
	}
	b.mu.Unlock()
	for i, c := range gone {
		closeNow(c)
		log.Info("connection closed: its session ended", "name", gonenames[i].String())
	}
	return len(gone)
}

// closeSessions ends at once everything the sessions in ended had open:
// every request of theirs being forwarded is cancelled, on every connection
// including spare (cancelForwards), and every browser connection, on the
// current tunnel or on one still ending, that carried a request of theirs
// is closed, but spare (nil for none). The caller holds no lock.
func (p *portal) closeSessions(ended []link.ID, spare *tls.Conn) {
	p.cancelForwards(ended)
	set := make(map[link.ID]bool, len(ended))
	for _, id := range ended {
		set[id] = true
	}
	p.mu.Lock()
	regs := make([]*browserConns, 0, len(p.regs))
	for r := range p.regs {
		regs = append(regs, r)
	}
	p.mu.Unlock()
	for _, r := range regs {
		r.closeSessions(set, spare, p.log)
	}
}

// closeNow closes a browser's TLS connection by closing the stream under
// it. tls.Conn.Close would first try to send the browser a closing alert,
// which waits up to five seconds on a browser that is not reading; the
// stream's close does not wait.
func closeNow(c *tls.Conn) {
	_ = c.NetConn().Close()
}

// connKey is the context key under which the server's connection context
// holds its *tls.Conn, so that a handler can name its connection.
type connKey struct{}

func connFrom(ctx context.Context) (*tls.Conn, bool) {
	c, ok := ctx.Value(connKey{}).(*tls.Conn)
	return c, ok
}

// sweepConns closes the current tunnel's connections for names no longer
// served as they were, by the grant in force (stillServed).
func (p *portal) sweepConns() {
	p.mu.Lock()
	reg := p.conns
	p.mu.Unlock()
	if reg != nil {
		reg.sweep(p.currentView, p.log)
	}
}

// nudgeServed tells servedLoop that the grant in force has changed, so that
// it arms its timer for the new grant's expiry. It never blocks.
func (p *portal) nudgeServed() {
	select {
	case p.servedNudge <- struct{}{}:
	default:
	}
}

// minExpiryWait keeps servedLoop from spinning on a timer of zero while the
// grant in force is at the edge of its expiry.
const minExpiryWait = 10 * time.Millisecond

// servedLoop closes the connections of names no longer served when the grant
// in force expires by blue's time, and cuts what credentials let through
// when they stop (cutCredentials): a timer is armed for the earlier of the
// expiry of the grant in force and its credentialsDeadline, for each grant
// put in force (the stored one at start included) and again after each
// firing, and both are looked at again every AlarmEvery as well, for a clock
// that was set rather than ran. A grant accepted closes and cuts what it no
// longer serves at once (applyGrant); this loop only re-arms its timer then,
// so that a grant with a later window moves the cut later.
func (p *portal) servedLoop(ctx context.Context) {
	tick := time.NewTicker(p.alarmEvery())
	defer tick.Stop()
	for {
		var expiry *time.Timer
		var expC <-chan time.Time
		if g := p.inForce(); g != nil {
			now := p.timeNow()
			at := g.Expires
			if c := credentialsDeadline(g, now.Unix()); c != 0 {
				at = min(at, c)
			}
			d := max(time.Unix(at, 0).Sub(now), minExpiryWait)
			expiry = time.NewTimer(d)
			expC = expiry.C
		}
		select {
		case <-ctx.Done():
			if expiry != nil {
				expiry.Stop()
			}
			return
		case <-expC:
		case <-tick.C:
		case <-p.servedNudge:
		}
		if expiry != nil {
			expiry.Stop()
		}
		p.sweepConns()
		p.cutCredentials()
	}
}
