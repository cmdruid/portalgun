package blue

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// The rule of a connection to a port with an owner (SPEC §8, "Proposed: the
// owner is checked at every connection"): before blue sends anything on a
// connection it opened to such a port, it asks the kernel for the socket at
// the other end of that very connection (Config.PeerOf), and goes on only
// if that socket is established, is the one asked for, has been accepted,
// and is the owner's. Until it is accepted blue asks again, sending
// nothing; anything else refuses at once.

// peerAnswer is what the rule makes of one answer of the kernel.
type peerAnswer int

const (
	// peerPass: the owner's service accepted blue's connection.
	peerPass peerAnswer = iota
	// peerWait: the connection is not accepted yet; ask again.
	peerWait
	// peerRefuse: anything else.
	peerRefuse
)

// The reasons the rule gives, for the log; fixed words.
const (
	ownedReasonNoTaker = "nothing takes connections on the port"
	ownedReasonUnasked = "the kernel cannot be asked"
	ownedReasonGone    = "the kernel knows no socket at the other end"
	// ownedReasonOtherSocket: the kernel answered for a socket that is not
	// the other end of blue's connection: with no connection by those ends,
	// it answers with the port's listener.
	ownedReasonOtherSocket = "the kernel answered for another socket"
	ownedReasonClosed      = "the service's end is not open"
	ownedReasonNotYours    = "accepted by another account"
	ownedReasonUnaccepted  = "not accepted in time"
	// ownedReasonDeferred: the other end stayed a connection being made
	// (SYN_RECV), as for a listener that asks the kernel to wait for data
	// before it hands a connection over (TCP_DEFER_ACCEPT); blue sends
	// none before it knows.
	ownedReasonDeferred = "the service waits for data before it accepts"
	// ownedReasonKernelSlow: the kernel did not answer blue's question about
	// a Unix socket within what was left of the connection's wait. The
	// kernel answers that question (unix_diag's exact lookup by inode) by
	// walking every Unix socket on the machine, so an account that holds
	// very many of them makes every question slow. Refused as any question
	// that fails, but it raises "kernel slow", not "owner unknown".
	ownedReasonKernelSlow = "the kernel was too slow to answer about the socket"
)

// peerVerdict is the rule for one answer of the kernel about the socket at
// the other end of blue's connection from local to remote, for a
// destination whose owner is owner:
//
//   - its ends must be the ones asked for, remote its own and local the
//     other (ownedReasonOtherSocket: the listener the kernel answers with
//     when no connection matches never passes);
//   - it must be established, or being made (SYN_RECV); any other state is
//     a connection the service has closed (ownedReasonClosed);
//   - with no inode it has not been accepted yet: wait, whoever the kernel
//     names as its owner meanwhile (a kernel names root, another the
//     listener's account);
//   - accepted, it must be established (ownedReasonClosed) and the owner's
//     (ownedReasonNotYours: another account's, root's included).
//
// The reason given with peerWait is the one to refuse with if the wait
// ends. It is a pure function.
func peerVerdict(p Peer, local, remote netip.AddrPort, owner uint32) (peerAnswer, string) {
	if unmapAP(p.Src) != unmapAP(remote) || unmapAP(p.Dst) != unmapAP(local) {
		return peerRefuse, ownedReasonOtherSocket
	}
	if p.State != TCPEstablished && p.State != TCPSynRecv {
		return peerRefuse, ownedReasonClosed
	}
	if p.Inode == 0 {
		if p.State == TCPSynRecv {
			return peerWait, ownedReasonDeferred
		}
		return peerWait, ownedReasonUnaccepted
	}
	if p.State != TCPEstablished {
		return peerRefuse, ownedReasonClosed
	}
	if p.UID != owner {
		return peerRefuse, ownedReasonNotYours
	}
	return peerPass, ""
}

func unmapAP(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

// The wait of a connection to a port with an owner: how long its opening
// may take; the first pause before the kernel is asked again, doubling to
// the longest; how long the whole wait for acceptance may last by the
// clock the caller gives; and how many questions it may ask in all, which
// bounds it whatever that clock does (some twenty-five are asked in a
// second).
const (
	defaultConnectWait = 2 * time.Second
	peerPauseFirst     = time.Millisecond
	peerPauseMost      = 50 * time.Millisecond
	peerAcceptWait     = time.Second
	peerAskings        = 32
)

// ownedDialer opens connections to ports on 127.0.0.1 and judges those to
// a port with an owner. Its pieces are given by its caller: the opening of
// a connection, the kernel's question, and the clock the wait runs on (now
// and after, the data path's).
type ownedDialer struct {
	dial        func(ctx context.Context, port int) (net.Conn, error)
	peerOf      func(local, remote netip.AddrPort) (Peer, error)
	now         func() time.Time
	after       afterFunc
	connectWait time.Duration
}

// open connects to 127.0.0.1:port within the dialer's connectWait (its own
// limit, whatever ctx allows: a dial the caller cannot cancel is still
// bounded), and, if owned, judges the connection (judge) before it is
// returned. It returns the connection with nothing sent on it, or nil and
// the reason; a connection refused is closed.
func (o ownedDialer) open(ctx context.Context, port int, owner uint32, owned bool) (net.Conn, string) {
	wait := o.connectWait
	if wait <= 0 {
		wait = defaultConnectWait
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	c, err := o.dial(dctx, port)
	cancel()
	if err != nil {
		return nil, ownedReasonNoTaker
	}
	if !owned {
		return c, ""
	}
	if why, ok := o.judge(ctx, c, port, owner); !ok {
		c.Close()
		return nil, why
	}
	return c, ""
}

// judge is the rule (peerVerdict) over the answers of the kernel about c,
// blue's connection to 127.0.0.1:port: it asks, and while the answer is to
// wait, it pauses (first peerPauseFirst, doubling to peerPauseMost) and
// asks again, at most peerAskings times, and never past peerAcceptWait from
// its first question by the dialer's clock, nor once ctx has ended. It
// sends nothing on c. A question that fails refuses (ownedReasonGone when
// the kernel knows no such socket, else ownedReasonUnasked).
func (o ownedDialer) judge(ctx context.Context, c net.Conn, port int, owner uint32) (string, bool) {
	ta, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		return ownedReasonUnasked, false
	}
	local := unmapAP(ta.AddrPort())
	remote := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port))
	return waitAccepted(ctx, o.now, o.after, func(func() time.Duration) (peerAnswer, string) {
		p, err := o.peerOf(local, remote)
		switch {
		case errors.Is(err, errPeerGone):
			return peerRefuse, ownedReasonGone
		case err != nil:
			return peerRefuse, ownedReasonUnasked
		}
		return peerVerdict(p, local, remote, owner)
	})
}

// waitAccepted is the wait of a connection with an owner, to a port or to a
// socket: it takes the verdict of ask, and while that is to wait, it pauses
// (first peerPauseFirst, doubling to peerPauseMost) and asks again, at most
// peerAskings times, and never past peerAcceptWait from its first question
// by the clock now, nor once ctx has ended. ask is given left, what is left
// of that second by the clock now (zero or less once it has passed), for a
// question whose time is bounded by the whole wait rather than a limit of
// its own (socketDialer.judge). It returns true on peerPass, and otherwise
// false and the reason of the last verdict.
func waitAccepted(ctx context.Context, now func() time.Time, after afterFunc, ask func(left func() time.Duration) (peerAnswer, string)) (string, bool) {
	start := now()
	left := func() time.Duration { return peerAcceptWait - now().Sub(start) }
	pause := peerPauseFirst
	for asked := 1; ; asked++ {
		ans, why := ask(left)
		switch ans {
		case peerPass:
			return "", true
		case peerRefuse:
			return why, false
		}
		if asked >= peerAskings || now().Sub(start)+pause > peerAcceptWait || !sleepBy(ctx, after, pause) {
			return why, false
		}
		pause = min(2*pause, peerPauseMost)
	}
}

// sleepBy waits d by the clock of after, and says false at once if ctx
// ends first.
func sleepBy(ctx context.Context, after afterFunc, d time.Duration) bool {
	done := make(chan struct{})
	stop := after(d, func() { close(done) })
	select {
	case <-done:
		return true
	case <-ctx.Done():
		stop()
		return false
	}
}

// machineAfter runs f once d has passed on the machine's clock.
func machineAfter(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}

// dialLoopback connects to 127.0.0.1:port, as the forwarder does.
func dialLoopback(ctx context.Context, port int) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}
