package e2e

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/cmdruid/portalgun/internal/blue"
)

// playedKernel is the machine's kernel as a test plays it: the listening
// sockets are set by the test, a connection blue makes to 127.0.0.1 on a
// port (dial) is taken by the listener there and accepted by that
// listener's owner, and the kernel's answer about it (peerOf) says so.
type playedKernel struct {
	socks atomic.Pointer[[]playedSocket]
	taken sync.Map // blue's played connections by its own port: the account that accepted them
	near  atomic.Int64
	// unaccepted is how many of the kernel's answers about each connection
	// of blue's show it not accepted yet (no inode), as the kernel does
	// while it waits in its listener's queue; 0 shows it accepted at once.
	unaccepted atomic.Int64
	askings    sync.Map // blue's connections by its own port: *atomic.Int64, the questions asked about them
}

// listening plays the machine's listening sockets.
func (k *playedKernel) listening(socks ...playedSocket) { k.socks.Store(&socks) }

// playedSocket is a socket listening on Addr:Port that the test plays,
// owned by UID.
type playedSocket struct {
	Addr netip.Addr
	Port int
	UID  uint32
}

// listener is a socket listening on a:port, owned by uid.
func listener(a string, port int, uid uint32) playedSocket {
	return playedSocket{Addr: netip.MustParseAddr(a), Port: port, UID: uid}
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

// taker is the played listener that takes a connection to 127.0.0.1:port.
func (k *playedKernel) taker(port int) (playedSocket, bool) {
	for _, s := range *k.socks.Load() {
		if s.Port == port && (s.Addr.String() == "127.0.0.1" || s.Addr.String() == "0.0.0.0") {
			return s, true
		}
	}
	return playedSocket{}, false
}

// dial plays the kernel taking blue's connection to 127.0.0.1:port, for
// the check of map: the played listener on 127.0.0.1 or 0.0.0.0 takes it,
// and its owner accepts it.
func (k *playedKernel) dial(_ context.Context, port int) (net.Conn, error) {
	s, ok := k.taker(port)
	if !ok {
		return nil, syscall.ECONNREFUSED
	}
	near := int(40000 + k.near.Add(1)%20000)
	k.taken.Store(near, s.UID)
	a, b := net.Pipe()
	b.Close()
	return &playedConn{Conn: a, local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: near}, done: func() {
		k.taken.Delete(near)
		k.askings.Delete(near)
	}}, nil
}

// peerOf plays the kernel's answer about the other end of blue's
// connection from local to remote: a played connection is accepted by its
// listener's owner, a real one (a forwarded request) by the owner of the
// listener played on its port, or svc's when none is played; each not yet
// accepted in its first k.unaccepted answers.
func (k *playedKernel) peerOf(local, remote netip.AddrPort) (blue.Peer, error) {
	uid := uint32(svcUID)
	if v, ok := k.taken.Load(int(local.Port())); ok {
		uid = v.(uint32)
	} else if s, ok := k.taker(int(remote.Port())); ok {
		uid = s.UID
	}
	n, _ := k.askings.LoadOrStore(int(local.Port()), new(atomic.Int64))
	if n.(*atomic.Int64).Add(1) <= k.unaccepted.Load() {
		return blue.Peer{State: blue.TCPEstablished, Src: remote, Dst: local}, nil
	}
	return blue.Peer{State: blue.TCPEstablished, UID: uid, Inode: 1, Src: remote, Dst: local}, nil
}
