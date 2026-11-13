package blue

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
	"golang.org/x/sys/unix"
)

// The tests of this file run against the kernel of the machine they run
// on, in one account: they open real sockets and read the real tables.

// serveAll accepts every connection to ln and holds each until its caller
// closes it, as a service waiting for a request does; all are closed when
// the test ends.
func serveAll(t *testing.T, ln net.Listener) {
	t.Helper()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var held []net.Conn
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(io.Discard, c)
				c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
}

// churn opens and closes a socket listening on 127.0.0.1 on the port
// port^0x8000, in a loop until the test ends: what a hostile account does
// to make a reading of the kernel's tables pass over a row. The two ports
// fall in the same bucket of the kernel's listening hash (its hash of an
// address and a port is the address's hash XOR the port, over fewer than
// 32768 buckets). It reports false if that port cannot be listened on.
func churn(t *testing.T, port int) bool {
	t.Helper()
	near := port ^ 0x8000
	if near < 1024 {
		return false
	}
	first, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(near))
	if err != nil {
		return false
	}
	first.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var lc net.ListenConfig
		for ctx.Err() == nil {
			ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:"+strconv.Itoa(near))
			if err == nil {
				ln.Close()
			}
		}
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })
	return true
}

// racedListener opens a listener on 127.0.0.1 on a port the system
// chooses, serving every connection, and starts churn beside it; it
// returns the listener's port.
func racedListener(t *testing.T) int {
	t.Helper()
	for range 50 {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		if !churn(t, port) {
			ln.Close()
			continue
		}
		serveAll(t, ln)
		return port
	}
	t.Fatal("no port found whose neighbour in the listening hash is free")
	return 0
}

// v6Only opens a socket listening on [::] on port (0 for one the system
// chooses) with IPV6_V6ONLY, serving every connection, and returns its
// port. Go sets IPV6_V6ONLY on a "tcp6" socket.
func v6Only(t *testing.T, port int) int {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::]:"+strconv.Itoa(port))
	if err != nil {
		t.Skipf("no IPv6 listener here: %v", err)
	}
	serveAll(t, ln)
	return ln.Addr().(*net.TCPAddr).Port
}

// kernelCheck is portCheck as blue runs it: a real connection and the
// kernel's tables, read through sockets.
func kernelCheck(port int, asker uint32, wait time.Duration, sockets func() ([]Socket, error)) (bool, string) {
	return portCheck(context.Background(), dialLoopback, sockets, wait, port, asker)
}

// Proves SPEC §6 ("A name's account": blue refuses the request unless the
// asking account is the one listening on that port), against the kernel
// of this machine: an account that holds [::]:P with IPV6_V6ONLY beside
// another account's 127.0.0.1:P, and opens and closes a socket in the same
// bucket of the kernel's listening hash in a loop to make blue's reading
// of the tables pass over the other's row, is never given the port. The
// rows of this process on the port are played as two accounts: those on
// 127.0.0.1 (the listener, and every connection it takes) are otherUID's,
// the rest ownerUID's, the asker.
func TestRegisterRaceForAnothersPort(t *testing.T) {
	port := racedListener(t)
	v6Only(t, port)
	me := uint32(os.Getuid())
	relabel := func(socks []Socket) []Socket {
		for i := range socks {
			if socks[i].Port == port && socks[i].UID == me {
				if socks[i].Addr.Unmap() == netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
					socks[i].UID = otherUID
				} else {
					socks[i].UID = ownerUID
				}
			}
		}
		return socks
	}
	w := startRequests(t, func(o *fixtureOpts) {
		base := o.config
		o.config = func(c *Config) {
			base(c)
			c.DialPort = nil
			c.Sockets = func() ([]Socket, error) {
				socks, err := readSocketTables()
				return relabel(socks), err
			}
		}
	})
	// Before the fix, the attacker was given the port within a few dozen
	// attempts in most runs, and within this many in all but a few.
	const tries = 800
	for i := range tries {
		id, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), port, grant.ModeLink)
		if err == nil {
			t.Fatalf("attempt %d of %d: the attacker was given another account's port (request %s)", i+1, tries, id)
		}
		if err != ErrPortNotYours {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
}

// Proves SPEC §6 (review of phase B), against the kernel of this machine:
// a socket listening on 127.0.0.1 on a port the system chooses takes
// blue's connection, and the other end of it is found under this
// account's number: the check passes for this account and fails for
// another number. The same holds while the connection waits in the queue
// of a listener that never accepts: the kernel writes the listener's
// owner on the row before it is accepted.
func TestPortCheckOnThisKernel(t *testing.T) {
	me := uint32(os.Getuid())
	served, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveAll(t, served)
	queued, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { queued.Close() })
	for _, ln := range []net.Listener{served, queued} {
		port := ln.Addr().(*net.TCPAddr).Port
		if ok, reason := kernelCheck(port, me, time.Minute, readSocketTables); !ok {
			t.Errorf("port %d: refused this account its own listener: %s", port, reason)
		}
		if ok, reason := kernelCheck(port, me+1, time.Minute, readSocketTables); ok || reason != portReasonNotMine {
			t.Errorf("port %d: another number: %v, %q", port, ok, reason)
		}
	}
}

// Proves SPEC §6 (review of phase B), against the kernel of this machine:
// a port where only a socket on [::] with IPV6_V6ONLY listens does not
// pass, for its own account either: nothing takes a connection to
// 127.0.0.1, which is refused.
func TestPortCheckV6OnlyRefused(t *testing.T) {
	port := v6Only(t, 0)
	ok, reason := kernelCheck(port, uint32(os.Getuid()), time.Minute, readSocketTables)
	if ok || reason != portReasonNoTaker {
		t.Fatalf("[::]:%d alone: %v, %q", port, ok, reason)
	}
}

// Proves SPEC §6 (review of phase B), against the kernel of this machine:
// no other socket can bind the address and port of a listener on
// 127.0.0.1, so none can make a row with the four values of the other end
// of blue's connection. Shown in one account: a second socket on
// 127.0.0.1:P, with SO_REUSEPORT or without, and one on 0.0.0.0:P, are
// refused as the address in use. (The kernel shares a port with
// SO_REUSEPORT only between sockets of one account, and only when the
// first set it too, which this listener did not.)
func TestNoSecondSocketOnTheListenersAddress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	reuse := &net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	for _, try := range []struct {
		what string
		lc   *net.ListenConfig
		addr string
	}{
		{"plain", &net.ListenConfig{}, "127.0.0.1:" + port},
		{"SO_REUSEPORT", reuse, "127.0.0.1:" + port},
		{"0.0.0.0", &net.ListenConfig{}, "0.0.0.0:" + port},
	} {
		l, err := try.lc.Listen(context.Background(), "tcp4", try.addr)
		if err == nil {
			l.Close()
			t.Errorf("%s: a second socket bound the listener's address", try.what)
			continue
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Errorf("%s: %v; want the address in use", try.what, err)
		}
	}
}

// Proves SPEC §6 (review of phase B), against the kernel of this machine:
// with blue's reading of the tables raced as the review raced it (a socket
// in the listener's bucket opened and closed in a loop), the check never
// passes for a number that is not the listener's, and for the listener's
// own number it passes or, when every reading passed over the connection's
// row, refuses: it is never wrongly allowed.
func TestPortCheckRaced(t *testing.T) {
	port := racedListener(t)
	me := uint32(os.Getuid())
	var readings atomic.Int64
	sockets := func() ([]Socket, error) {
		readings.Add(1)
		return readSocketTables()
	}
	const checks = 300
	passed, unseen := 0, 0
	for range checks {
		ok, reason := kernelCheck(port, me, time.Minute, sockets)
		switch {
		case ok:
			passed++
		case reason == portReasonUnseen:
			unseen++
		default:
			t.Fatalf("the listener's own number refused: %s", reason)
		}
		if ok, reason := kernelCheck(port, me+1, time.Minute, sockets); ok || (reason != portReasonNotMine && reason != portReasonUnseen) {
			t.Fatalf("another number: %v, %q", ok, reason)
		}
	}
	t.Logf("own number: %d of %d passed, %d refused unseen; %d readings for %d checks", passed, checks, unseen, readings.Load(), 2*checks)
}

// Proves SPEC §6 (review of phase B), against the kernel of this machine:
// a listener whose queue of connections waiting to be accepted is full
// and never accepts. The kernel drops blue's opening of a connection, so
// nothing takes it within the wait, and the request is refused; were the
// connection to complete all the same, its row would carry the listener's
// owner, so another number never passes.
func TestPortCheckQueueFull(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := unix.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	port := sa.(*unix.SockaddrInet4).Port
	// Fill the queue: connect until a connection is not taken in time.
	var held []net.Conn
	t.Cleanup(func() {
		for _, c := range held {
			c.Close()
		}
	})
	full := false
	for range 16 {
		c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond)
		if err != nil {
			full = true
			break
		}
		held = append(held, c)
	}
	if !full {
		t.Fatal("the queue never filled")
	}
	me := uint32(os.Getuid())
	ok, reason := kernelCheck(port, me, 200*time.Millisecond, readSocketTables)
	t.Logf("a full queue after %d connections: own number %v, %q", len(held), ok, reason)
	if ok || reason != portReasonNoTaker {
		t.Errorf("own number: %v, %q; want refused, nothing takes the connection", ok, reason)
	}
	if ok, _ := kernelCheck(port, me+1, 200*time.Millisecond, readSocketTables); ok {
		t.Error("another number passed")
	}
}

// Proves SPEC §6 (review of phase B): a reading that passed over the row of
// the connection's other end is followed by another, a fresh reading each
// time, at most five in all; the row seen in the fifth passes, and never
// seen refuses. A reading that fails refuses at once.
func TestPortCheckReadsAgain(t *testing.T) {
	w := &requestWorld{conns: map[int]Socket{}}
	w.socks.Store(&[]Socket{listening("127.0.0.1", 8080, ownerUID)})
	for _, tc := range []struct {
		missed int
		want   bool
		reason string
		reads  int
	}{
		{0, true, "", 1},
		{4, true, "", 5},
		{5, false, portReasonUnseen, 5},
		{100, false, portReasonUnseen, 5},
	} {
		reads := 0
		sockets := func() ([]Socket, error) {
			reads++
			if reads <= tc.missed {
				return *w.socks.Load(), nil
			}
			return w.sockets()
		}
		ok, reason := portCheck(context.Background(), w.dial, sockets, time.Minute, 8080, ownerUID)
		if ok != tc.want || reason != tc.reason || reads != tc.reads {
			t.Errorf("row missed in %d readings: %v, %q after %d readings", tc.missed, ok, reason, reads)
		}
	}
	w.fail.Store(true)
	reads := 0
	failing := func() ([]Socket, error) { reads++; return w.sockets() }
	if ok, reason := portCheck(context.Background(), w.dial, failing, time.Minute, 8080, ownerUID); ok || reason != portReasonUnread || reads != 1 {
		t.Errorf("a reading that fails: %v, %q after %d readings", ok, reason, reads)
	}
	if n := w.open(); n != 0 {
		t.Errorf("%d connections left open", n)
	}
}

// Proves SPEC §6 (review of phase B): blue makes its connection and reads
// the tables without the lock that the acceptance of grants and the
// making of links take: a link is made while a request's connection is
// still being made.
func TestRegisterLeavesJudgeFree(t *testing.T) {
	dialling, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	var w *requestWorld
	w = startRequests(t, func(o *fixtureOpts) {
		base := o.config
		o.config = func(c *Config) {
			base(c)
			c.DialPort = func(ctx context.Context, port int) (net.Conn, error) {
				close(dialling)
				<-release
				return w.dial(ctx, port)
			}
		}
	})
	t.Cleanup(free)
	w.listen(8080, ownerUID)
	done := make(chan error, 1)
	go func() {
		_, err := w.blue.Register(ownerUID, mustName(t, "a.example.test"), 8080, grant.ModeLink)
		done <- err
	}()
	<-dialling
	made := make(chan error, 1)
	go func() {
		_, err := w.blue.NewLink(selfUID, mustName(t, linkHost), link.DefaultOptions())
		made <- err
	}()
	var linkErr error
	testutil.Eventually(t, within, "a link made while the request's connection is made", func() bool {
		select {
		case linkErr = <-made:
			return true
		default:
			return false
		}
	})
	free()
	if linkErr != nil {
		t.Fatalf("the link: %v", linkErr)
	}
	if err := <-done; err != nil {
		t.Fatalf("the request: %v", err)
	}
}
