package blue

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// handshake completes the TLS handshake on a browser's stream c, as a server
// with the configuration configFor gives for its hello, and returns the TLS
// connection. The whole handshake, from the first byte of the hello to the
// client's last message, must end within the handshake limit of the call
// (SPEC §11): a stream on which no hello arrives, or a handshake that stalls
// midway, is closed then, as is one that fails or is refused, and so is
// every stream once ctx ends.
//
// A challenge handshake (isChallengeHello: the authority's validation, which
// is through in well under a second) has a shorter limit of its own: as soon
// as its hello is read, the deadline is brought forward to the challenge
// limit from then, so that a stranger's stalled one cannot hold one of the
// name's few challenge places at red for the whole handshake limit.
//
// A hello that configFor refuses (a name not served) gets nothing: the
// stream is closed without a byte written, not even an alert, as red closes
// what it refuses, so that refusals look alike (SPEC §11). The refusal is
// decided from the hello before anything is written; once it is, quietConn
// lets nothing more through.
//
// http.Server would bound a handshake by the smallest of its read limits
// (Server.tlsHandshakeTimeout: ReadHeaderTimeout here) and nothing else, so
// blue does the handshake itself and hands the server finished connections.
func handshake(ctx context.Context, c net.Conn, configFor func(*tls.ClientHelloInfo) (*tls.Config, error), lim limits, now func() time.Time) (*tls.Conn, bool) {
	deadline := now().Add(lim.handshake)
	if err := c.SetDeadline(deadline); err != nil {
		_ = c.Close()
		return nil, false
	}
	qc := &quietConn{Conn: c}
	cfg := &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		conf, err := configFor(hello)
		if err != nil {
			qc.mute.Store(true)
			return nil, err
		}
		if isChallengeHello(hello) {
			if d := now().Add(lim.challengeHandshake); d.Before(deadline) {
				if err := c.SetDeadline(d); err != nil {
					return nil, err
				}
			}
		}
		return conf, nil
	}}
	tc := tls.Server(qc, cfg)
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

// quietConn is a browser's stream under its TLS connection. Once mute is
// set, when the hello's name has been refused, nothing more is written to
// the stream.
type quietConn struct {
	net.Conn
	mute atomic.Bool
}

func (c *quietConn) Write(p []byte) (int, error) {
	if c.mute.Load() {
		return 0, errRefused
	}
	return c.Conn.Write(p)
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
