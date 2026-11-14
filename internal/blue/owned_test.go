package blue

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"
)

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"):
// the rule for one answer of the kernel, a row for each way it passes,
// waits and refuses.
func TestPeerVerdict(t *testing.T) {
	const owner, other = 1001, 1002
	ok := func(state uint8, uid, inode uint32) Peer {
		return Peer{State: state, UID: uid, Inode: inode, Src: testServiceEnd, Dst: testBlueEnd}
	}
	for _, tc := range []struct {
		what string
		p    Peer
		ans  peerAnswer
		why  string
	}{
		// Proves SPEC §8: an established connection, accepted, of the owner, with the ends asked for, passes.
		{"accepted by the owner", ok(TCPEstablished, owner, 7), peerPass, ""},
		// Proves SPEC §8: the ends of a mapped address are read as IPv4.
		{"mapped ends", Peer{State: TCPEstablished, UID: owner, Inode: 7,
			Src: netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), 8080), Dst: testBlueEnd}, peerPass, ""},
		// Proves SPEC §8: not accepted yet (no inode) waits, whoever the kernel names meanwhile.
		{"unaccepted, no owner", ok(TCPEstablished, 0, 0), peerWait, ownedReasonUnaccepted},
		{"unaccepted, the listener's account", ok(TCPEstablished, other, 0), peerWait, ownedReasonUnaccepted},
		{"unaccepted, the owner", ok(TCPEstablished, owner, 0), peerWait, ownedReasonUnaccepted},
		// Proves SPEC §8: a connection a listener holds back until data comes waits, with its own reason.
		{"deferred", ok(TCPSynRecv, owner, 0), peerWait, ownedReasonDeferred},
		// Proves SPEC §8: an accepted connection of another account refuses at once.
		{"another account", ok(TCPEstablished, other, 7), peerRefuse, ownedReasonNotYours},
		// Proves SPEC §8: an accepted connection of root refuses at once.
		{"root", ok(TCPEstablished, 0, 7), peerRefuse, ownedReasonNotYours},
		// Proves SPEC §8: a connection the service has already closed refuses at once.
		{"FIN_WAIT1", ok(TCPFinWait1, 0, 0), peerRefuse, ownedReasonClosed},
		{"FIN_WAIT2", ok(TCPFinWait2, 0, 0), peerRefuse, ownedReasonClosed},
		{"CLOSE_WAIT", ok(TCPCloseWait, owner, 7), peerRefuse, ownedReasonClosed},
		{"TIME_WAIT", ok(TCPTimeWait, 0, 0), peerRefuse, ownedReasonClosed},
		{"LAST_ACK", ok(TCPLastAck, owner, 7), peerRefuse, ownedReasonClosed},
		{"CLOSING", ok(TCPClosing, owner, 7), peerRefuse, ownedReasonClosed},
		{"CLOSE", ok(TCPClose, owner, 7), peerRefuse, ownedReasonClosed},
		{"SYN_SENT", ok(TCPSynSent, owner, 7), peerRefuse, ownedReasonClosed},
		{"SYN_RECV with an inode", ok(TCPSynRecv, owner, 7), peerRefuse, ownedReasonClosed},
		// Proves SPEC §8: the listener the kernel answers with when no connection matches never passes, though its owner is the owner.
		{"the listener instead", Peer{State: TCPListen, UID: owner, Inode: 7, Src: testServiceEnd, Dst: netip.MustParseAddrPort("0.0.0.0:0")},
			peerRefuse, ownedReasonOtherSocket},
		// Proves SPEC §8: a socket whose ends are not those asked for refuses.
		{"another connection", Peer{State: TCPEstablished, UID: owner, Inode: 7, Src: testServiceEnd,
			Dst: netip.MustParseAddrPort("127.0.0.1:41001")}, peerRefuse, ownedReasonOtherSocket},
		{"another port", Peer{State: TCPEstablished, UID: owner, Inode: 7, Src: netip.MustParseAddrPort("127.0.0.1:8081"),
			Dst: testBlueEnd}, peerRefuse, ownedReasonOtherSocket},
		{"the ends swapped", Peer{State: TCPEstablished, UID: owner, Inode: 7, Src: testBlueEnd, Dst: testServiceEnd},
			peerRefuse, ownedReasonOtherSocket},
		{"no ends", Peer{State: TCPEstablished, UID: owner, Inode: 7}, peerRefuse, ownedReasonOtherSocket},
	} {
		ans, why := peerVerdict(tc.p, testBlueEnd, testServiceEnd, owner)
		if ans != tc.ans || why != tc.why {
			t.Errorf("%s: %v %q; want %v %q", tc.what, ans, why, tc.ans, tc.why)
		}
	}
}

// fakeConn is blue's end of a connection a test plays: its own end is
// testBlueEnd, and it records what is written on it and whether it was
// closed.
type fakeConn struct {
	net.Conn
	mu      sync.Mutex
	written int
	closed  bool
}

func (c *fakeConn) LocalAddr() net.Addr { return net.TCPAddrFromAddrPort(testBlueEnd) }
func (c *fakeConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.written += len(b)
	return len(b), nil
}
func (c *fakeConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

// fakeTime is a clock that moves only when a pause is taken: after lets d
// pass at once (or, frozen, lets nothing pass) and runs f.
type fakeTime struct {
	at     time.Time
	frozen bool
	pauses []time.Duration
}

func (f *fakeTime) now() time.Time { return f.at }
func (f *fakeTime) after(d time.Duration, fn func()) func() bool {
	f.pauses = append(f.pauses, d)
	if !f.frozen {
		f.at = f.at.Add(d)
	}
	fn()
	return func() bool { return false }
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"):
// a connection to a port with an owner is returned, with nothing sent on
// it, only once the kernel shows it accepted by the owner; until then blue
// asks again after a pause of a thousandth of a second doubling to a
// twentieth, for at most a second by the clock it is given and at most
// peerAskings times; anything else refuses at once and closes it.
func TestOwnedDialerWaits(t *testing.T) {
	const owner = 1001
	accepted := Peer{State: TCPEstablished, UID: owner, Inode: 7, Src: testServiceEnd, Dst: testBlueEnd}
	waiting := Peer{State: TCPEstablished, UID: 0, Inode: 0, Src: testServiceEnd, Dst: testBlueEnd}
	other := Peer{State: TCPEstablished, UID: owner + 1, Inode: 7, Src: testServiceEnd, Dst: testBlueEnd}
	deferred := Peer{State: TCPSynRecv, UID: owner, Src: testServiceEnd, Dst: testBlueEnd}
	errAny := errors.New("any")
	// answers gives the kernel's answer to the nth question (from 1).
	for _, tc := range []struct {
		what    string
		answers func(n int) (Peer, error)
		frozen  bool
		why     string
		asked   int
		pauses  []time.Duration // nil: not checked
	}{
		// Proves SPEC §8: accepted by the owner at once passes at once.
		{"at once", func(int) (Peer, error) { return accepted, nil }, false, "", 1, []time.Duration{}},
		// Proves SPEC §8: blue waits for acceptance, a thousandth of a second first, doubling.
		{"after three", func(n int) (Peer, error) {
			if n <= 3 {
				return waiting, nil
			}
			return accepted, nil
		}, false, "", 4, []time.Duration{time.Millisecond, 2 * time.Millisecond, 4 * time.Millisecond}},
		// Proves SPEC §8: not accepted within the second refuses, after about twenty-five questions.
		{"never accepted", func(int) (Peer, error) { return waiting, nil }, false, ownedReasonUnaccepted, 25, nil},
		// Proves SPEC §8: the number of questions is bounded whatever the clock does.
		{"a clock that stands still", func(int) (Peer, error) { return waiting, nil }, true, ownedReasonUnaccepted, peerAskings, nil},
		// Proves SPEC §8: a listener that waits for data is refused after the wait, with its own reason.
		{"deferred", func(int) (Peer, error) { return deferred, nil }, false, ownedReasonDeferred, 25, nil},
		// Proves SPEC §8: another account's acceptance refuses at once.
		{"another account", func(int) (Peer, error) { return other, nil }, false, ownedReasonNotYours, 1, []time.Duration{}},
		// Proves SPEC §8: another account's acceptance after a wait refuses at once.
		{"waited, then another", func(n int) (Peer, error) {
			if n <= 2 {
				return waiting, nil
			}
			return other, nil
		}, false, ownedReasonNotYours, 3, []time.Duration{time.Millisecond, 2 * time.Millisecond}},
		// Proves SPEC §8: a question the kernel does not answer refuses.
		{"the kernel not asked", func(int) (Peer, error) { return Peer{}, errAny }, false, ownedReasonUnasked, 1, []time.Duration{}},
		{"an answer that does not parse", func(int) (Peer, error) { return Peer{}, errPeerAnswer }, false, ownedReasonUnasked, 1, []time.Duration{}},
		{"no such socket", func(int) (Peer, error) { return Peer{}, errPeerGone }, false, ownedReasonGone, 1, []time.Duration{}},
	} {
		ft := &fakeTime{at: time.Unix(1e9, 0), frozen: tc.frozen}
		c := &fakeConn{}
		asked := 0
		o := ownedDialer{
			dial: func(context.Context, int) (net.Conn, error) { return c, nil },
			peerOf: func(local, remote netip.AddrPort) (Peer, error) {
				asked++
				if local != testBlueEnd || remote != testServiceEnd {
					t.Fatalf("%s: asked about %v -> %v", tc.what, local, remote)
				}
				return tc.answers(asked)
			},
			now: ft.now, after: ft.after,
		}
		got, why := o.open(context.Background(), 8080, owner, true)
		if why != tc.why || asked != tc.asked || (tc.why == "") != (got != nil) {
			t.Errorf("%s: %v %q after %d questions; want %q after %d", tc.what, got != nil, why, asked, tc.why, tc.asked)
		}
		if tc.pauses != nil && !equalDurations(ft.pauses, tc.pauses) {
			t.Errorf("%s: pauses %v; want %v", tc.what, ft.pauses, tc.pauses)
		}
		if !tc.frozen {
			if waited := ft.at.Sub(time.Unix(1e9, 0)); waited > peerAcceptWait {
				t.Errorf("%s: waited %v", tc.what, waited)
			}
		}
		for _, d := range ft.pauses {
			if d < peerPauseFirst || d > peerPauseMost {
				t.Errorf("%s: a pause of %v", tc.what, d)
			}
		}
		if c.written != 0 {
			t.Errorf("%s: %d bytes sent before the check ended", tc.what, c.written)
		}
		if c.closed != (tc.why != "") {
			t.Errorf("%s: closed %v", tc.what, c.closed)
		}
	}
}

func equalDurations(a, b []time.Duration) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"):
// the connection's opening has a limit of its own, whatever its caller's
// context allows; one that fails is nothing taking connections, and the
// kernel is not asked. A port without an owner is not judged.
func TestOwnedDialerOpening(t *testing.T) {
	asked := 0
	peerOf := func(netip.AddrPort, netip.AddrPort) (Peer, error) { asked++; return Peer{}, errPeerAsk }
	ft := &fakeTime{at: time.Unix(1e9, 0)}
	var left time.Duration
	var hasDeadline bool
	o := ownedDialer{
		dial: func(ctx context.Context, _ int) (net.Conn, error) {
			var deadline time.Time
			deadline, hasDeadline = ctx.Deadline()
			left = time.Until(deadline)
			<-ctx.Done()
			return nil, ctx.Err()
		},
		peerOf: peerOf, now: ft.now, after: ft.after,
		connectWait: 20 * time.Millisecond,
	}
	c, why := o.open(context.WithoutCancel(context.Background()), 8080, 1001, true)
	if c != nil || why != ownedReasonNoTaker || asked != 0 {
		t.Fatalf("an opening that never ends: %v %q, %d questions", c != nil, why, asked)
	}
	if !hasDeadline || left > 20*time.Millisecond {
		t.Errorf("the opening's deadline: %v %v", hasDeadline, left)
	}
	o.connectWait = 0
	o.dial = func(ctx context.Context, _ int) (net.Conn, error) {
		var deadline time.Time
		deadline, hasDeadline = ctx.Deadline()
		left = time.Until(deadline)
		return &fakeConn{}, nil
	}
	if c, why := o.open(context.Background(), 8080, 0, false); c == nil || why != "" || asked != 0 {
		t.Errorf("a port without an owner: %v %q, %d questions", c != nil, why, asked)
	}
	if !hasDeadline || left > defaultConnectWait {
		t.Errorf("the default opening's deadline: %v %v", hasDeadline, left)
	}
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"),
// against the kernel of this machine: a real connection to a listener of
// this account passes for this account once accepted, and refuses another
// number; a listener that never accepts is refused as not accepted in
// time, never passed.
func TestOwnedDialerOnThisKernel(t *testing.T) {
	me := uint32(os.Getuid())
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	serveAll(t, ln)
	stuck, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stuck.Close() })
	o := ownedDialer{dial: dialLoopback, peerOf: kernelPeer(time.Now), now: time.Now, after: machineAfter}
	if _, err := o.peerOf(testBlueEnd, testServiceEnd); errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	c, why := o.open(context.Background(), port, me, true)
	if c == nil {
		t.Fatalf("own listener refused: %q", why)
	}
	c.Close()
	if c, why := o.open(context.Background(), port, me+1, true); c != nil || why != ownedReasonNotYours {
		t.Errorf("another number: %v %q", c != nil, why)
	}
	sp := stuck.Addr().(*net.TCPAddr).Port
	if c, why := o.open(context.Background(), sp, me, true); c != nil || why != ownedReasonUnaccepted {
		t.Errorf("never accepted: %v %q", c != nil, why)
	}
}
