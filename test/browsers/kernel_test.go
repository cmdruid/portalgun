//go:build browsers

package browsers

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/cmdruid/portalgun/internal/blue"
)

// kernel plays the kernel so that it agrees with the accounts the world
// plays: every service the world serves is run by svc, so every connection
// blue makes to a port, to judge a register or a map (dial) or to forward
// a request, is accepted by svc (peerOf). The real kernel would name the
// account that runs the tests.
type kernel struct {
	near atomic.Int64
}

// dial plays the kernel taking blue's connection to 127.0.0.1:port.
func (k *kernel) dial(_ context.Context, port int) (net.Conn, error) {
	near := int(40000 + k.near.Add(1)%20000)
	a, b := net.Pipe()
	b.Close()
	return &playedConn{Conn: a, local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: near}}, nil
}

// peerOf plays the kernel's answer: the other end of blue's connection is
// established and accepted by svc.
func (k *kernel) peerOf(local, remote netip.AddrPort) (blue.Peer, error) {
	return blue.Peer{State: blue.TCPEstablished, UID: svcUID, Inode: 1, Src: remote, Dst: local}, nil
}

// playedConn is blue's end of a connection the test plays.
type playedConn struct {
	net.Conn
	local *net.TCPAddr
}

func (c *playedConn) LocalAddr() net.Addr { return c.local }
