package e2e

import (
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/cmdruid/portalgun/internal/blue"
)

// playedKernel is the machine's kernel as a test plays it: the listening
// sockets are set by the test, and the kernel's answer about a connection
// blue makes to 127.0.0.1 on a port (peerOf) is that the listener there takes
// it and its owner accepts it.
type playedKernel struct {
	socks atomic.Pointer[[]playedSocket]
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

// taker is the played listener that takes a connection to 127.0.0.1:port.
func (k *playedKernel) taker(port int) (playedSocket, bool) {
	for _, s := range *k.socks.Load() {
		if s.Port == port && (s.Addr.String() == "127.0.0.1" || s.Addr.String() == "0.0.0.0") {
			return s, true
		}
	}
	return playedSocket{}, false
}

// peerOf plays the kernel's answer about the other end of blue's
// connection from local to remote: a forwarded request is accepted by the
// owner of the listener played on its port, or svc's when none is played;
// each not yet accepted in its first k.unaccepted answers.
func (k *playedKernel) peerOf(local, remote netip.AddrPort) (blue.Peer, error) {
	uid := uint32(svcUID)
	if s, ok := k.taker(int(remote.Port())); ok {
		uid = s.UID
	}
	n, _ := k.askings.LoadOrStore(int(local.Port()), new(atomic.Int64))
	if n.(*atomic.Int64).Add(1) <= k.unaccepted.Load() {
		return blue.Peer{State: blue.TCPEstablished, Src: remote, Dst: local}, nil
	}
	return blue.Peer{State: blue.TCPEstablished, UID: uid, Inode: 1, Src: remote, Dst: local}, nil
}
