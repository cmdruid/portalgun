package e2e

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/cmdruid/portalgun/internal/blue"
)

// svcKernel plays the machine's tables of sockets for the worlds that give a
// name the account svc and run for longer than blue's owners' pass: every
// service there is svc's, so a connection blue makes to a port is taken by
// svc, and the tables then hold its other end under svc. The real tables
// would name the account that runs the tests, and the pass would hold the
// name.
type svcKernel struct {
	near  atomic.Int64
	taken sync.Map // the near port of blue's open connections: the row of their other end
}

// dial plays the kernel taking blue's connection to 127.0.0.1:port.
func (k *svcKernel) dial(_ context.Context, port int) (net.Conn, error) {
	near := int(40000 + k.near.Add(1)%20000)
	k.taken.Store(near, blue.Socket{Addr: netip.MustParseAddr("127.0.0.1"), Port: port,
		Remote: netip.MustParseAddr("127.0.0.1"), RemotePort: near, State: blue.TCPEstablished, UID: svcUID})
	a, b := net.Pipe()
	b.Close()
	return &playedConn{Conn: a, local: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: near}, done: func() { k.taken.Delete(near) }}, nil
}

// sockets plays the kernel's tables: the other ends of blue's open connections.
func (k *svcKernel) sockets() ([]blue.Socket, error) {
	var out []blue.Socket
	k.taken.Range(func(_, v any) bool {
		out = append(out, v.(blue.Socket))
		return true
	})
	return out, nil
}
