//go:build browsers

package browsers

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/cmdruid/portalgun/internal/blue"
)

// kernel plays the machine's tables of sockets so that they agree with the
// accounts the world plays: every service the world serves is run by svc, so
// a connection blue makes to a port is taken by svc, and the tables then
// hold its other end under svc. The real tables would name the account that
// runs the tests.
type kernel struct {
	near  atomic.Int64
	taken sync.Map // the near port of blue's open connections: the row of their other end
	// listening is the ports the world's services listen on, by svc: the
	// rows a mapping and the owners' pass read. Empty unless a world plays
	// a wildcard.
	listening sync.Map
}

// listen plays svc's service listening on port.
func (k *kernel) listen(port int) {
	k.listening.Store(port, blue.Socket{Addr: netip.MustParseAddr("127.0.0.1"), Port: port,
		Remote: netip.IPv4Unspecified(), State: blue.TCPListen, UID: svcUID})
}

// dial plays the kernel taking blue's connection to 127.0.0.1:port.
func (k *kernel) dial(_ context.Context, port int) (net.Conn, error) {
	near := int(40000 + k.near.Add(1)%20000)
	k.taken.Store(near, blue.Socket{Addr: netip.MustParseAddr("127.0.0.1"), Port: port,
		Remote: netip.MustParseAddr("127.0.0.1"), RemotePort: near, State: blue.TCPEstablished, UID: svcUID})
	a, b := net.Pipe()
	b.Close()
	return &playedConn{Conn: a, local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: near}, done: func() { k.taken.Delete(near) }}, nil
}

// sockets plays the kernel's tables: the other ends of blue's open connections.
func (k *kernel) sockets() ([]blue.Socket, error) {
	var out []blue.Socket
	k.taken.Range(func(_, v any) bool {
		out = append(out, v.(blue.Socket))
		return true
	})
	k.listening.Range(func(_, v any) bool {
		out = append(out, v.(blue.Socket))
		return true
	})
	return out, nil
}

// playedConn is blue's end of a connection the test plays.
type playedConn struct {
	net.Conn
	local *net.TCPAddr
	done  func()
}

func (c *playedConn) LocalAddr() net.Addr { return c.local }
func (c *playedConn) Close() error {
	c.done()
	return c.Conn.Close()
}
