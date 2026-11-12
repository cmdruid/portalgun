package blue

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

// handshake completes the TLS handshake on a browser's stream c, as a server
// with cfg, and returns the TLS connection. The whole handshake, from the
// first byte of the hello to the client's last message, must end within
// limit of the call (SPEC §11): a stream on which no hello arrives, or a
// handshake that stalls midway, is closed then, as is one that fails or is
// refused, and so is every stream once ctx ends.
//
// http.Server would bound a handshake by the smallest of its read limits
// (Server.tlsHandshakeTimeout: ReadHeaderTimeout here) and nothing else, so
// blue does the handshake itself and hands the server finished connections.
func handshake(ctx context.Context, c net.Conn, cfg *tls.Config, limit time.Duration, now func() time.Time) (*tls.Conn, bool) {
	if err := c.SetDeadline(now().Add(limit)); err != nil {
		_ = c.Close()
		return nil, false
	}
	tc := tls.Server(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = c.Close()
		return nil, false
	}
	if err := c.SetDeadline(time.Time{}); err != nil {
		_ = c.Close()
		return nil, false
	}
	return tc, true
}

// streamListener is the one listener the TLS server for browsers serves on.
// Its Accept returns the connections handed to it: the tunnel's browser
// streams and, while one is open, the loopback challenge port's connections.
// It listens on nothing itself.
type streamListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newStreamListener() *streamListener {
	return &streamListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

// hand passes c to the server. It closes c and returns false if the listener
// is closed first.
func (l *streamListener) hand(c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.closed:
		_ = c.Close()
		return false
	}
}

func (l *streamListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *streamListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *streamListener) Addr() net.Addr { return tunnelAddr{} }

// tunnelAddr names the listener's address: the tunnel, which has no address
// of its own on this machine.
type tunnelAddr struct{}

func (tunnelAddr) Network() string { return "tunnel" }
func (tunnelAddr) String() string  { return "tunnel" }
