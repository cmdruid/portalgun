package e2e

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/cmdruid/portalgun/internal/blue"
)

// svcKernel plays the kernel for the worlds that give a name the account
// svc: every service there is svc's, so every connection blue makes to a
// port, to judge a register or a map (dial) or to forward a request, is
// accepted by svc (peerOf). The real kernel would name the account that
// runs the tests, and blue would refuse the name's requests.
type svcKernel struct {
	near atomic.Int64
}

// dial plays the kernel taking blue's connection to 127.0.0.1:port.
func (k *svcKernel) dial(_ context.Context, port int) (net.Conn, error) {
	near := int(40000 + k.near.Add(1)%20000)
	a, b := net.Pipe()
	b.Close()
	return &playedConn{Conn: a, local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: near}, done: func() {}}, nil
}

// peerOf plays the kernel's answer: the other end of blue's connection is
// established and accepted by svc.
func (k *svcKernel) peerOf(local, remote netip.AddrPort) (blue.Peer, error) {
	return blue.Peer{State: blue.TCPEstablished, UID: svcUID, Inode: 1, Src: remote, Dst: local}, nil
}
