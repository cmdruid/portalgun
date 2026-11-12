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
		srv.spawn(func() { srv.handle(conn) })
	}
	cancel()
	_ = ln.Close()
	srv.wg.Wait()
	return lnErr
}

// handle reads a connection's hello and routes it.
func (srv *server) handle(conn net.Conn) {
	s := srv.s
	client, ok := clientAddr(conn)
	if !ok {
		_ = conn.Close()
		s.log.Info("connection refused: its address cannot be carried")
		return
	}
	logClient := client.Addr().String()

	// The hello is read under the server's context, so that Serve ending
	// cuts it short.
	stop := context.AfterFunc(srv.ctx, func() { _ = conn.Close() })
	_ = conn.SetReadDeadline(time.Now().Add(s.cfg.HelloTimeout))
	h, rec, err := readHello(conn, maxHello)
	_ = conn.SetReadDeadline(time.Time{})
	if !stop() || err != nil {
		_ = conn.Close()
		if err != nil {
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
		srv.runTunnel(rc, logClient)
		return
	}
	srv.runBrowser(rc, h.name, client, logClient)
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

// browserConn is one browser connection routed to a portal.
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

// setStream attaches the stream to the portal, or closes it and returns false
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

// runBrowser routes a browser's connection to the portal that holds name.
func (srv *server) runBrowser(conn net.Conn, name names.Name, client netip.AddrPort, logClient string) {
	s := srv.s
	ctx, cancel := context.WithCancel(srv.ctx)
	defer cancel()
	c := &browserConn{name: name, conn: conn, cancel: cancel}

	s.mu.Lock()
	var pt *portal
	if s.file != nil {
		if key, _, ok := s.file.lookup(name); ok {
			pt = s.portals[key]
		}
	}
	if pt != nil {
		c.portal = pt
		pt.add(c)
	}
	s.mu.Unlock()
	if pt == nil {
		_ = conn.Close()
		s.log.Info("connection refused: no connected portal holds the name", "name", name.String(), "client", logClient)
		return
	}
	defer func() {
		s.mu.Lock()
		pt.remove(c)
		s.mu.Unlock()
	}()

	stop := context.AfterFunc(ctx, c.close)
	defer stop()
	st, err := pt.tun.Open(ctx, client)
	if err != nil {
		c.close()
		s.log.Info("connection refused: no stream to the portal", "name", name.String(), "portal", pt.name, "client", logClient)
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
