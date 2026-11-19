package red

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// server is one call of Serve: the connections it accepted live under its
// context and are counted in its wait group, so that Serve can end them all
// and wait for every goroutine it started.
type server struct {
	s   *state
	ctx context.Context
	wg  sync.WaitGroup
}

// spawn runs f as one of the server's goroutines.
func (srv *server) spawn(f func()) {
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		f()
	}()
}

// serve is Serve.
func (s *state) serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	loaded := s.file != nil
	s.mu.Unlock()
	if !loaded {
		return ErrNoFile
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.mu.Lock()
	s.serving++
	s.mu.Unlock()
	s.syncDNS()
	defer func() {
		s.mu.Lock()
		s.serving--
		s.mu.Unlock()
		s.syncDNS()
	}()
	srv := &server{s: s, ctx: ctx}
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	var lnErr error
	var backoff time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			var te interface{ Temporary() bool }
			if errors.As(err, &te) && te.Temporary() {
				// Out of descriptors and the like: wait a little and go on,
				// as net/http does.
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				t := time.NewTimer(backoff)
				select {
				case <-t.C:
				case <-ctx.Done():
					t.Stop()
				}
				continue
			}
			s.log.Error("listener failed; red stops serving")
			lnErr = err
			break
		}
		backoff = 0
		pl, client, ok := srv.admit(conn)
		if !ok {
			continue
		}
		srv.spawn(func() {
			defer pl.release()
			srv.handle(conn, pl, client)
		})
	}
	cancel()
	_ = ln.Close()
	srv.wg.Wait()
	return lnErr
}

// admit counts a connection just accepted as waiting for its hello, closing
// the waiting connections the limiter evicts for it, and sets its
// keep-alive. A connection whose address cannot be carried, or that finds
// the total full with nothing waiting, is closed at once, with nothing read
// and nothing sent, and admit returns false.
func (srv *server) admit(conn net.Conn) (*place, netip.AddrPort, bool) {
	s := srv.s
	client, ok := clientAddr(conn)
	var src netip.Prefix
	if ok {
		src, ok = sourceOf(client.Addr())
	}
	if !ok {
		_ = conn.Close()
		s.log.Info("connection refused: its address cannot be carried")
		return nil, netip.AddrPort{}, false
	}
	pl, evicted, reason := s.lim.wait(src, func() { _ = conn.Close() })
	s.evict(evicted)
	if pl == nil {
		_ = conn.Close()
		s.log.Info("connection refused: limit reached", "limit", reason, "client", client.Addr().String())
		return nil, netip.AddrPort{}, false
	}
	setKeepAlive(conn)
	return pl, client, true
}

// evict closes the connections the limiter took out for newer ones, with
// nothing sent, and logs each.
func (s *state) evict(evicted []eviction) {
	for _, e := range evicted {
		e.close()
		s.log.Info("connection closed for a newer one: limit reached", "limit", e.word, "full", e.full)
	}
}

// handle reads a connection's hello and routes it. pl is the connection's
// place in the limits; the caller releases it once handle returns.
func (srv *server) handle(conn net.Conn, pl *place, client netip.AddrPort) {
	s := srv.s
	logClient := client.Addr().String()

	// The hello is read under the server's context, so that Serve ending
	// cuts it short.
	stop := context.AfterFunc(srv.ctx, func() { _ = conn.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.HelloTimeout))
	h, rec, err := readHello(conn, maxHello)
	_ = conn.SetReadDeadline(time.Time{})
	if !stop() || err != nil {
		_ = conn.Close()
		if err != nil && !pl.evicted() { // an eviction has its own line
			s.log.Info("connection refused", "client", logClient, "reason", err.Error())
		}
		return
	}
	rc := &replayConn{Conn: conn, pending: rec}

	if h.name == s.cfg.TunnelName {
		if !h.tunnel {
			_ = conn.Close()
			s.log.Info("connection refused: tunnel name without the tunnel protocol", "client", logClient)
			return
		}
		// The tunnel leaves the total for the tunnel handshakes; it leaves
		// those too once it is up (runTunnel).
		evicted, ok := pl.handshake()
		s.evict(evicted)
		if !ok {
			_ = conn.Close() // evicted while its hello was read
			return
		}
		srv.runTunnel(rc, pl, logClient)
		return
	}
	srv.runBrowser(rc, h, pl, client, logClient)
}

// clientAddr returns conn's remote address as an opening line carries it: an
// IPv4-mapped address unmapped and any zone dropped.
func clientAddr(conn net.Conn) (netip.AddrPort, bool) {
	var ap netip.AddrPort
	switch a := conn.RemoteAddr().(type) {
	case *net.TCPAddr:
		ap = a.AddrPort()
	case nil:
		return netip.AddrPort{}, false
	default:
		p, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return netip.AddrPort{}, false
		}
		ap = p
	}
	addr := ap.Addr().Unmap().WithZone("")
	if !addr.IsValid() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr, ap.Port()), true
}

// browserConn is one browser connection routed to a machine.
type browserConn struct {
	name   names.Name
	portal *portal
	conn   net.Conn
	cancel context.CancelFunc // ends the opening of the stream

	once   sync.Once
	mu     sync.Mutex
	closed bool
	stream net.Conn
}

// setStream attaches the stream to the machine, or closes it and returns false
// if the connection was closed meanwhile.
func (c *browserConn) setStream(st net.Conn) bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = st.Close()
		return false
	}
	c.stream = st
	c.mu.Unlock()
	return true
}

// close ends the connection on both sides. It may be called more than once,
// from any goroutine, and never waits on the other side.
func (c *browserConn) close() {
	c.once.Do(func() {
		c.cancel()
		c.mu.Lock()
		c.closed = true
		st := c.stream
		c.mu.Unlock()
		_ = c.conn.Close()
		if st != nil {
			_ = st.Close()
		}
	})
}

// runBrowser routes a browser's connection to the machine that holds name.
// It counts the connection, in pl, toward its machine's, its name's and its
// name-and-source's limits, or toward its name's challenge handshakes, and
// refuses it if one is full.
func (srv *server) runBrowser(conn net.Conn, h hello, pl *place, client netip.AddrPort, logClient string) {
	s := srv.s
	name := h.name
	ctx, cancel := context.WithCancel(srv.ctx)
	defer cancel()
	c := &browserConn{name: name, conn: conn, cancel: cancel}

	s.mu.Lock()
	var (
		pt        *portal
		limitName names.Name // the name the per-name limits count it as (P-C7)
	)
	if s.file != nil {
		if key, _, ln, ok := s.file.lookup(name); ok {
			pt, limitName = s.portals[key], ln
		}
	}
	reason, waiting := "", true
	var evicted []eviction
	if pt != nil {
		// Counted under mu, so that a tunnel or a grant that ends meanwhile
		// finds the connection among its machine's. A name under a wildcard
		// portal counts as the portal's name: the whole label is one name.
		if evicted, reason, waiting = pl.enter(pt.key, limitName, h.challenge); waiting && reason == "" {
			c.portal = pt
			pt.add(c)
		}
	}
	s.mu.Unlock()
	s.evict(evicted)
	if !waiting {
		_ = conn.Close() // evicted while its hello was read
		return
	}
	if pt == nil {
		_ = conn.Close()
		s.log.Info("connection refused: no connected machine holds the name", "name", name.String(), "client", logClient)
		return
	}
	if reason != "" {
		_ = conn.Close()
		s.log.Info("connection refused: limit reached", "limit", reason, "name", name.String(), "client", logClient)
		return
	}
	defer func() {
		s.mu.Lock()
		pt.remove(c)
		s.mu.Unlock()
	}()

	stop := context.AfterFunc(ctx, c.close)
	defer stop()
	// A machine that stops taking streams must not hold the browser's
	// connection, unread, for ever.
	octx, ocancel := context.WithTimeout(ctx, s.cfg.OpenTimeout)
	st, err := pt.tun.Open(octx, client)
	// Late by what Open reports, not by octx afterwards: its timer for the
	// deadline may not have run yet when the tunnel's has.
	late := errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil
	ocancel()
	if err != nil {
		c.close()
		if errors.Is(err, tunnel.ErrMemory) {
			// No room for the stream's receive window, in the machine's
			// budget or the process's (P-C15): refused as a busy machine
			// is, its line gated as a flood of them would repeat it.
			s.mu.Lock()
			due, unlogged := pt.memoryLog.due(s.cfg.Clock.Elapsed())
			s.mu.Unlock()
			if due {
				s.log.Info("connection refused: limit reached", "limit", limitPortal, "name", name.String(), "portal", pt.name, "client", logClient, "not_logged", unlogged)
			}
			return
		}
		if late {
			s.log.Info("connection closed: the machine did not take its stream in time", "name", name.String(), "portal", pt.name, "client", logClient)
		} else {
			s.log.Info("connection refused: no stream to the machine", "name", name.String(), "portal", pt.name, "client", logClient)
		}
		return
	}
	if !c.setStream(st) {
		return
	}

	done := make(chan struct{})
	srv.spawn(func() {
		defer close(done)
		_, _ = io.Copy(st, conn) // the recorded hello first, then the rest
		c.close()
	})
	_, _ = io.Copy(conn, st)
	c.close()
	<-done
}
