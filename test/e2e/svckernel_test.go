package e2e

import (
	"net/netip"

	"github.com/cmdruid/portalgun/internal/blue"
)

// svcKernel plays the kernel for the worlds that give a name the account
// svc: every service there is svc's, so every connection blue makes to a
// port to forward a request is accepted by svc (peerOf). The real kernel
// would name the account that runs the tests, and blue would refuse the
// name's requests.
type svcKernel struct{}

// peerOf plays the kernel's answer: the other end of blue's connection is
// established and accepted by svc.
func (k *svcKernel) peerOf(local, remote netip.AddrPort) (blue.Peer, error) {
	return blue.Peer{State: blue.TCPEstablished, UID: svcUID, Inode: 1, Src: remote, Dst: local}, nil
}
