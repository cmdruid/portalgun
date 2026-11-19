package red

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// machine is one live tunnel to a blue.
type portal struct {
	key  signed.PublicKey
	name string // the machine's name from its grant, for logs
	tun  *tunnel.Red

	// wake asks the sender to bring the machine up to date; it holds at most
	// one request.
	wake chan struct{}

	// Guarded by state.mu.
	conns  map[*browserConn]struct{}
	byName map[names.Name]int // open connections for each name
	values []heldValue        // the challenge values held for its wildcard
	// memoryLog gates the line logged for a browser's connection refused
	// because the stream's window found no room (P-C15).
	memoryLog logGate

	// fullLog gates the line logged for a challenge value not taken because
	// the wildcard holds the most. Only the receiver uses it.
	fullLog logGate
	// When the receiver last handled a report (measured time), whether it
	// ever has, and how many it dropped as too soon after (ReportGap).
	// Only the receiver uses the first two; the count is read when the
	// tunnel ends.
	reportAt       time.Duration
	reported       bool
	reportsDropped atomic.Uint64
}

// logGateEvery is the least measured time between two lines a logGate
// lets through.
const logGateEvery = time.Second

// logGate lets a line repeated by a machine's messages be logged at most
// once every logGateEvery, with the count of those not logged before it.
type logGate struct {
	logged   time.Duration
	ever     bool
	unlogged uint64
}

// due reports whether a line is due at now, measured time, and if so how
// many were not logged since the last; if not, it counts this one.
func (g *logGate) due(now time.Duration) (bool, uint64) {
	return g.dueEvery(now, logGateEvery)
}

// dueEvery is due, with every as the least time between two lines.
func (g *logGate) dueEvery(now, every time.Duration) (bool, uint64) {
	if g.ever && now-g.logged < every {
		g.unlogged++
		return false, 0
	}
	n := g.unlogged
	g.logged, g.ever, g.unlogged = now, true, 0
	return true, n
}

// add and remove keep the machine's connections. The caller holds state.mu.
func (pt *portal) add(c *browserConn) {
	pt.conns[c] = struct{}{}
	pt.byName[c.name]++
}

func (pt *portal) remove(c *browserConn) {
	if _, ok := pt.conns[c]; !ok {
		return
	}
	delete(pt.conns, c)
	if pt.byName[c.name]--; pt.byName[c.name] <= 0 {
		delete(pt.byName, c.name)
	}
}

// kick asks the machine's sender to send whatever changed.
func (pt *portal) kick() {
	select {
	case pt.wake <- struct{}{}:
	default:
	}
}

// runTunnel completes a blue's tunnel on conn and serves it until it
// ends.
//
// The connection counts, in pl, toward the tunnel handshakes until the tunnel
// is up, and nowhere after (SPEC §11, "A full house").
func (srv *server) runTunnel(conn net.Conn, pl *place, logClient string) {
	s := srv.s
	s.mu.Lock()
	var statement []byte
	if s.file != nil {
		statement = s.file.statement
	}
	s.mu.Unlock()
	if statement == nil {
		_ = conn.Close()
		return
	}
	// The pace is checked once the machine has proven its key, and before
	// red sends anything on the tunnel or displaces the machine's live one
	// (P-C16): a tunnel over it has cost red its TLS handshake alone.
	var overPace string
	tun, err := tunnel.Accept(srv.ctx, conn, s.id, statement, s.paced(&overPace), s.cfg.Tunnel)
	if err != nil {
		if overPace != "" {
			s.refusedForPace(overPace, logClient)
			return
		}
		if errors.Is(err, tunnel.ErrUnknownPortal) {
			// Anyone can prove a key of their own: a stranger's tunnels
			// are logged at most once every strangerLogEvery in all.
			s.refusedStranger(logClient)
			return
		}
		s.log.Info("tunnel refused", "client", logClient, "reason", tunnelReason(err))
		return
	}
	pl.leave()
	key := tun.PortalKey()
	pt := &portal{
		key:    key,
		tun:    tun,
		wake:   make(chan struct{}, 1),
		conns:  make(map[*browserConn]struct{}),
		byName: make(map[names.Name]int),
	}

	// The file may have changed since Accept asked: the key must still be
	// in it.
	s.mu.Lock()
	var old *portal
	ok := s.file != nil && s.file.grants[key] != nil
	if ok {
		pt.name = s.file.grants[key].grant.Portal
		old = s.portals[key]
		s.portals[key] = pt
		n := s.notes[key]
		if n == nil {
			n = &note{}
			s.notes[key] = n
		}
		if old != nil && n.displaced < push.MaxDisplaced {
			n.displaced++
		}
	}
	s.mu.Unlock()
	if !ok {
		_ = tun.Close()
		s.log.Info("tunnel refused: machine left the file", "client", logClient)
		return
	}
	if old != nil {
		s.log.Info("tunnel replaced by a new one from the same machine", "portal", pt.name, "client", logClient)
		// The old tunnel is told, and closed, on a goroutine of its own:
		// a slow or stalled old tunnel never holds up the new one.
		srv.spawn(func() { displace(srv.ctx, old.tun) })
	}
	s.log.Info("tunnel up", "portal", pt.name, "client", logClient)
	s.changed(key)

	stop := context.AfterFunc(srv.ctx, func() { _ = tun.Close() })
	defer stop()

	pt.kick()
	srv.spawn(func() { s.sender(pt, statement) })
	s.receiver(pt)

	// The tunnel has ended: it takes its browser connections with it.
	_ = tun.Close()
	s.mu.Lock()
	ended := false
	if s.portals[key] == pt {
		delete(s.portals, key)
		if n := s.notes[key]; n != nil {
			n.last = s.cfg.Clock.Now() // the tunnel was last up now
			ended = true
		}
	}
	victims := make([]*browserConn, 0, len(pt.conns))
	for c := range pt.conns {
		victims = append(victims, c)
	}
	s.mu.Unlock()
	for _, c := range victims {
		c.close()
	}
	if n := pt.reportsDropped.Load(); n > 0 {
		s.log.Info("tunnel down", "portal", pt.name, "reports_dropped", n)
	} else {
		s.log.Info("tunnel down", "portal", pt.name)
	}
	if ended {
		s.changed(key)
	}
}

// displaceWait is the most time red gives a displaced tunnel: to take the
// displaced message and, as a blue does on reading it, to close the
// tunnel itself. Then red closes it anyway.
const displaceWait = time.Second

// displace tells the blue end of tun that a second tunnel from its key has
// replaced it, and closes tun (SPEC §5, "reconnection and displacement").
// Blue closes a tunnel it was told is displaced; red waits for that, so that
// the message is read before the tunnel ends, but never longer than
// displaceWait from the start, however slowly the old tunnel takes data or
// whether it closes at all. A send not done by then is abandoned.
func displace(ctx context.Context, tun *tunnel.Red) {
	ctx, cancel := context.WithTimeout(ctx, displaceWait)
	defer cancel()
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		_ = tun.Send(ctx, tunnel.Message{Type: tunnel.TypeDisplaced})
	}()
	select {
	case <-sent:
		select {
		case <-tun.Done():
		case <-ctx.Done():
		}
	case <-tun.Done():
	case <-ctx.Done():
	}
	_ = tun.Close()
	// A send still waiting for the control stream ends with the tunnel.
	<-sent
}

// changed tells the service that the notes of key changed.
func (s *state) changed(key signed.PublicKey) {
	if s.cfg.OnNote != nil {
		s.cfg.OnNote(key)
	}
}

// sender brings the machine up to date whenever it is woken: the statement
// first if it changed, then the grant if it changed. sent is the statement
// tunnel.Accept sent. Only the sender sends, so what the machine receives is
// always in the order the files were loaded.
func (s *state) sender(pt *portal, sent []byte) {
	var sentGrant []byte
	for {
		select {
		case <-pt.wake:
		case <-pt.tun.Done():
			return
		}
		statement, env, ok := s.statementAndGrant(pt.key)
		if !ok {
			_ = pt.tun.Close()
			return
		}
		if !bytes.Equal(statement, sent) {
			if !s.send(pt, tunnel.Message{Type: tunnel.TypeStatement, Envelope: statement}) {
				return
			}
			sent = statement
		}
		if !bytes.Equal(env, sentGrant) {
			if !s.send(pt, tunnel.Message{Type: tunnel.TypeGrant, Envelope: env}) {
				return
			}
			sentGrant = env
		}
	}
}

// send sends m to the machine within SendTimeout. A send that fails or is not
// done in time closes the tunnel, and send returns false: a machine that
// keeps its tunnel alive but takes nothing must not stall every later
// update. The machine reconnects and is sent what is current then.
func (s *state) send(pt *portal, m tunnel.Message) bool {
	return s.sendBy(pt, func(ctx context.Context) error { return pt.tun.Send(ctx, m) })
}

// sendBy is send with the tunnel's Send given as send. Whether the send was
// late is what the send reports, not what the context says afterwards: the
// tunnel's timer for the deadline and the context's may run in either order.
func (s *state) sendBy(pt *portal, send func(context.Context) error) bool {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.SendTimeout)
	err := send(ctx)
	cancel()
	if err == nil {
		return true
	}
	_ = pt.tun.Close()
	if errors.Is(err, context.DeadlineExceeded) {
		s.log.Info("tunnel closed: the machine did not take an update in time", "portal", pt.name)
	}
	return false
}

// receiver reads the machine's control messages until the tunnel ends. The
// tunnel bounds each message; red keeps one report, each replacing the
// last, so nothing the machine sends grows red's memory. It handles at most
// one report each ReportGap. A hello carries
// nothing and is not kept.
func (s *state) receiver(pt *portal) {
	for {
		m, err := pt.tun.Receive(context.Background())
		if err != nil {
			return
		}
		switch m.Type {
		case tunnel.TypeChallenge:
			if s.challengeValue(pt, m.Value) {
				s.log.Warn("tunnel closed: a challenge from a machine with no wildcard", "portal", pt.name)
				_ = pt.tun.Close()
				return
			}
		case tunnel.TypeChallengeWithdraw:
			s.withdrawValue(pt, m.Value)
		case tunnel.TypeReport:
			// At most one report a ReportGap is handled: one sooner is
			// dropped unread, and counted, so that a machine cannot make
			// red verify reports as fast as it can send them.
			now := s.cfg.Clock.Elapsed()
			if pt.reported && now-pt.reportAt < s.cfg.ReportGap {
				pt.reportsDropped.Add(1)
				continue
			}
			pt.reportAt, pt.reported = now, true
			if !reportFrom(m.Envelope, pt.key) {
				// A machine that proved its key sends only its own
				// reports: anything else breaks the protocol, and is said
				// once for the tunnel, which it ends.
				s.log.Warn("tunnel closed: a report that is not the machine's own", "portal", pt.name)
				_ = pt.tun.Close()
				return
			}
			report := bytes.Clone(m.Envelope)
			kept := false
			s.mu.Lock()
			// Only the machine's live tunnel, and only while the machine is
			// in the file, keeps a report: the newest replaces the last.
			if n := s.notes[pt.key]; n != nil && s.portals[pt.key] == pt {
				n.report = report
				kept = true
			}
			s.mu.Unlock()
			if kept {
				s.changed(pt.key)
			}
		}
	}
}

// reportFrom reports whether env is a report signed by key about key.
func reportFrom(env []byte, key signed.PublicKey) bool {
	payload, err := signed.Open(signed.Report, env, key, grant.MaxReport)
	if err != nil {
		return false
	}
	r, err := grant.ParseReport(payload)
	return err == nil && r.PortalKey == key.String()
}

// tunnelReason is a fixed text for why a tunnel was not set up.
func tunnelReason(err error) string {
	switch {
	case errors.Is(err, tunnel.ErrUnknownPortal):
		return "portal key is in no grant"
	case errors.Is(err, tunnel.ErrHandshake):
		return "handshake refused"
	case errors.Is(err, context.Canceled):
		return "red is stopping"
	case errors.Is(err, context.DeadlineExceeded):
		return "handshake too slow"
	}
	return "handshake failed"
}
