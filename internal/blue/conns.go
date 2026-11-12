package blue

import (
	"context"
	"crypto/tls"
	"log/slog"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// servedAs is how a grant serves a name: whether it does, and the port and
// mode of its entry.
type servedAs struct {
	ok   bool
	port int
	mode grant.Mode
}

// servedAsIn returns how g serves n; nil serves nothing.
func servedAsIn(g *grant.Grant, n names.Name) servedAs {
	e, ok := lookupServed(g, n)
	if !ok {
		return servedAs{}
	}
	return servedAs{ok: true, port: e.Port, mode: e.Mode}
}

// stillServed is the rule for an open browser connection (SPEC §5,
// "reconnection and displacement"): a connection opened for n while it was
// served as was stays open only while the grant in force, g, serves n in
// the same way: the name is in it, with the same port and mode. A grant
// that removes the name, or changes its entry's port or mode, and a grant
// in force that has expired (g is nil), close it.
func stillServed(was servedAs, g *grant.Grant, n names.Name) bool {
	return was.ok && servedAsIn(g, n) == was
}

// connRecord is what the registry keeps of one browser connection.
type connRecord struct {
	name     names.Name
	served   servedAs
	hijacked bool
}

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
type browserConns struct {
	mu    sync.Mutex
	conns map[*tls.Conn]connRecord
}

func newBrowserConns() *browserConns {
	return &browserConns{conns: make(map[*tls.Conn]connRecord)}
}

// add records c, opened for n, as the grant in force (inForce, read under
// mu) serves n at this moment. If it does not serve n, c is not recorded and
// add returns false: the caller closes it.
func (b *browserConns) add(c *tls.Conn, n names.Name, inForce func() *grant.Grant) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := servedAsIn(inForce(), n)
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

// sweep closes every connection whose name the grant in force (inForce,
// read under mu) no longer serves as it did when the connection was opened
// (stillServed), and forgets it. It returns how many it closed.
func (b *browserConns) sweep(inForce func() *grant.Grant, log *slog.Logger) int {
	var gone []*tls.Conn
	var gonenames []names.Name
	b.mu.Lock()
	g := inForce()
	for c, r := range b.conns {
		if !stillServed(r.served, g, r.name) {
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

// size is how many connections are recorded.
func (b *browserConns) size() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.conns)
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
// served by the grant in force.
func (p *portal) sweepConns() {
	p.mu.Lock()
	reg := p.conns
	p.mu.Unlock()
	if reg != nil {
		reg.sweep(p.inForce, p.log)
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
// in force expires by blue's time: a timer is armed for the expiry of each
// grant put in force, and the connections are looked at again every
// AlarmEvery as well, for a clock that was set rather than ran. A grant
// accepted closes what it no longer serves at once (applyGrant); this loop
// only re-arms its timer then.
func (p *portal) servedLoop(ctx context.Context) {
	tick := time.NewTicker(p.alarmEvery())
	defer tick.Stop()
	for {
		var expiry *time.Timer
		var expC <-chan time.Time
		if g := p.inForce(); g != nil {
			d := max(time.Unix(g.Expires, 0).Sub(p.timeNow()), minExpiryWait)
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
	}
}
