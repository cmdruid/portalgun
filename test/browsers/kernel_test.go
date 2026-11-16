//go:build browsers

package browsers

import (
	"net/netip"

	"github.com/cmdruid/portalgun/internal/blue"
)

// kernel plays the kernel so that it agrees with the accounts the world
// plays: every service the world serves is run by svc, so every connection
// blue makes to a port to forward a request is accepted by svc (peerOf). The
// real kernel would name the account that runs the tests.
type kernel struct{}

// peerOf plays the kernel's answer: the other end of blue's connection is
// established and accepted by svc.
func (k *kernel) peerOf(local, remote netip.AddrPort) (blue.Peer, error) {
	return blue.Peer{State: blue.TCPEstablished, UID: svcUID, Inode: 1, Src: remote, Dst: local}, nil
}
