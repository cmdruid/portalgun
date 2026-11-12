package blue

import (
	"net"
	"sync"
)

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
