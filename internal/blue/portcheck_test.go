package blue

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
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

// relabelled plays the kernel's real tables with their owners renamed: a
// row of this test's account is the owner's (ownerUID), and while steal is
// set a row on a port in stolen is another account's (otherUID).
type relabelled struct {
	steal  atomic.Bool
	stolen sync.Map // port -> true
}

func (r *relabelled) sockets() ([]Socket, error) {
	socks, err := readSocketTables()
	if err != nil {
		return nil, err
	}
	me := uint32(os.Getuid())
	for i := range socks {
		if socks[i].UID != me {
			continue
		}
		socks[i].UID = ownerUID
		if _, ok := r.stolen.Load(socks[i].Port); ok && r.steal.Load() {
			socks[i].UID = otherUID
		}
	}
	return socks, nil
}

// startRelabelled is a mapWorld on the kernel of this machine: real
// connections, and the real tables relabelled by r.
func startRelabelled(t *testing.T, r *relabelled, more func(*Config)) *mapWorld {
	t.Helper()
	return startMaps(t, func(o *fixtureOpts) {
		base := o.config
		o.config = func(c *Config) {
			base(c)
			c.DialPort = nil
			c.Sockets = r.sockets
			if more != nil {
				more(c)
			}
		}
	})
}

// stuckListener listens on 127.0.0.1:port with a queue of connections
// waiting to be accepted of one, and never accepts: once one connection
// waits, the kernel drops every later opening, which then takes as long as
// its caller waits. It reports false if the port cannot be bound. The
// socket is closed when the test ends.
func stuckListener(t *testing.T, port int) bool {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		unix.Close(fd)
		return false
	}
	if err := unix.Listen(fd, 0); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return true
}

// randomLabels returns n distinct random names under the wildcard hive, in
// ascending order, with first among them.
func randomLabels(n int, first string) []string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	out := []string{first}
	for i := 0; len(out) < n; i++ {
		out = append(out, "bbbbbbbbbbbbbb"+string(alphabet[i/32])+string(alphabet[i%32])+".hive.example.test")
	}
	slices.Sort(out)
	return out
}

// stuckBlock finds a block of ports below those the system hands out whose
// first port is free and whose next n can each be held by a stuckListener;
// it serves the first (serveAll) and returns it.
func stuckBlock(t *testing.T, n int) int {
	t.Helper()
	for b := 20000; b+n < 32000; b += n + 1 {
		ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(b))
		if err != nil {
			continue
		}
		ok := true
		for i := 1; i <= n && ok; i++ {
			ok = stuckListener(t, b+i)
		}
		if !ok {
			ln.Close()
			continue
		}
		serveAll(t, ln)
		return b
	}
	t.Fatal("no free block of ports")
	return 0
}

// timedPass runs one owners' pass and returns how long it took, failing the
// test if it does not end within the tests' wait.
func timedPass(t *testing.T, p *portal, what string) time.Duration {
	t.Helper()
	done := make(chan time.Duration, 1)
	start := time.Now()
	go func() { p.ownersPass(); done <- time.Since(start) }()
	var took time.Duration
	testutil.Eventually(t, within, what+": the pass ended", func() bool {
		select {
		case took = <-done:
			return true
		default:
			return false
		}
	})
	return took
}

// Proves SPEC §8: the pass that checks every served name's owner is bounded in time whatever the names (review of phase C).
//
// Against the kernel of this machine: the wildcard's account maps 255 random
// names to ports whose queue it keeps full, so that every connection to
// them waits its whole time, and one more to a port it serves. A pass still
// ends within its deadline, the fixed names and that port are judged in it,
// and when that port passes to another account just after a pass, the next
// pass ends its mapping.
func TestOwnersPassBounded(t *testing.T) {
	r := &relabelled{}
	w := startRelabelled(t, r, nil)
	p := w.blue.impl
	const stuck = 255
	base := stuckBlock(t, stuck)
	rn := randomLabels(stuck+1, "aaaaaaaaaaaaaaaa.hive.example.test")
	g := wildGrant(base, w.fixedPort)
	g.Entries = append(g.Entries, grant.Entry{Kind: grant.KindRandom, Names: rn, FirstPort: base, LastPort: base + grant.MaxPortBlock - 1})
	w.sendWild(g)
	w.waitAccepted()
	if err := w.blue.Map(ownerUID, mustName(t, rn[0]), base); err != nil {
		t.Fatal(err)
	}
	for i, name := range rn[1:] {
		if err := w.blue.Map(ownerUID, mustName(t, name), base+1+i); err != nil {
			t.Fatalf("map %d: %v", base+1+i, err)
		}
	}
	r.stolen.Store(base, true)
	fastMapped := func() bool {
		return slices.ContainsFunc(w.mapped(), func(m mapping) bool { return m.name == mustName(t, rn[0]) })
	}
	took := timedPass(t, p, "first")
	t.Logf("a pass over %d stuck ports took %v", stuck, took)
	if took > defaultOwnersDeadline+2*time.Second {
		t.Errorf("the pass took %v, past its deadline of %v", took, defaultOwnersDeadline)
	}
	if !fastMapped() {
		t.Fatal("the mapping of the port served ended")
	}
	for _, n := range []string{fixedOpen, fixedLink, rn[0]} {
		if _, ok := p.currentView().lookup(mustName(t, n)); !ok {
			t.Errorf("%s not served after the first pass", n)
		}
	}
	// The port passes to another account just after the pass.
	r.steal.Store(true)
	took = timedPass(t, p, "second")
	t.Logf("the next pass took %v", took)
	if took > defaultOwnersDeadline+2*time.Second {
		t.Errorf("the next pass took %v, past its deadline of %v", took, defaultOwnersDeadline)
	}
	if fastMapped() {
		t.Fatal("the mapping of the port that passed to another account was not ended by the next pass")
	}
}

// unacceptedFor is a reading of w's tables in which the other ends of
// blue's connections have no owner (the kernel writes 0, as while they wait
// to be accepted) in the first n readings, and the listener's owner after.
// It counts the readings.
func unacceptedFor(w *requestWorld, n int, reads *int) func() ([]Socket, error) {
	return func() ([]Socket, error) {
		*reads++
		socks, err := w.sockets()
		if err != nil || *reads > n {
			return socks, err
		}
		for i := range socks {
			if socks[i].State != TCPListen {
				socks[i].UID = 0
			}
		}
		return socks, nil
	}
}

// Proves SPEC §6: while the other end of blue's connection has no owner
// yet (not yet accepted), the tables are read again after a pause, with
// the connection open: the owner seen in a later reading passes; never
// seen within portAcceptReadings readings (19 pauses), or within the
// connection's wait, refuses as not taken in time, never as another
// account's, and the port is slow. Another account's number seen after 0
// refuses at once.
func TestCheckPortsWaitsForAccept(t *testing.T) {
	w := &requestWorld{conns: map[int]Socket{}}
	w.socks.Store(&[]Socket{listening("127.0.0.1", 8080, ownerUID)})
	at := ownedPort{port: 8080, uid: ownerUID}
	ctx := context.Background()
	for _, tc := range []struct {
		what     string
		unowned  int // readings with no owner
		pauses   int // pauses the wait allows, -1 for any
		reason   string
		reads    int
		paused   int
		slowPort bool
	}{
		{"accepted at once", 0, -1, "", 1, 0, false},
		{"accepted after three readings", 3, -1, "", 4, 3, false},
		{"accepted in the last reading", portAcceptReadings - 1, -1, "", portAcceptReadings, portAcceptReadings - 1, false},
		{"never accepted", 1000, -1, portReasonUnaccepted, portAcceptReadings, portAcceptReadings - 1, true},
		{"the wait ends first", 1000, 2, portReasonUnaccepted, 3, 3, true},
	} {
		reads, paused := 0, 0
		pause := func(context.Context) bool {
			paused++
			return tc.pauses < 0 || paused <= tc.pauses
		}
		res, slow := checkPorts(ctx, ctx, w.dial, filtered(unacceptedFor(w, tc.unowned, &reads)), pause, time.Minute, 1, []ownedPort{at})
		if res[at] != tc.reason || reads != tc.reads || paused != tc.paused || slow[8080] != tc.slowPort {
			t.Errorf("%s: %q after %d readings and %d pauses, slow %v", tc.what, res[at], reads, paused, slow[8080])
		}
	}
	// No owner, then another account's number: refused at once.
	reads := 0
	unowned := unacceptedFor(w, 2, &reads)
	other := func() ([]Socket, error) {
		socks, err := unowned()
		for i := range socks {
			if socks[i].State != TCPListen && reads > 2 {
				socks[i].UID = otherUID
			}
		}
		return socks, err
	}
	res, _ := checkPorts(ctx, ctx, w.dial, filtered(other), func(context.Context) bool { return true }, time.Minute, 1, []ownedPort{at})
	if res[at] != portReasonNotMine || reads != 3 {
		t.Errorf("no owner, then another's: %q after %d readings", res[at], reads)
	}
	if n := w.open(); n != 0 {
		t.Errorf("%d connections left open", n)
	}
}

// Proves SPEC §6: a port whose connection is never accepted does not hold
// up the others checked with it: they are judged in the first reading,
// while it alone is read again; it alone is slow.
func TestCheckPortsUnacceptedAlone(t *testing.T) {
	w := &requestWorld{conns: map[int]Socket{}}
	w.socks.Store(&[]Socket{listening("127.0.0.1", 8080, ownerUID), listening("127.0.0.1", 9090, ownerUID)})
	stuck, fine := ownedPort{port: 8080, uid: ownerUID}, ownedPort{port: 9090, uid: ownerUID}
	reads := 0
	var asked [][]int
	sockets := func(_ context.Context, q *tableQuery) ([]Socket, error) {
		reads++
		var ports []int
		for p := range q.ports {
			ports = append(ports, p)
		}
		slices.Sort(ports)
		asked = append(asked, ports)
		socks, _ := w.sockets()
		for i := range socks {
			if socks[i].State != TCPListen && socks[i].Port == 8080 {
				socks[i].UID = 0
			}
		}
		return slices.DeleteFunc(socks, func(s Socket) bool { return !q.keep(s) }), nil
	}
	ctx := context.Background()
	res, slow := checkPorts(ctx, ctx, w.dial, sockets, func(context.Context) bool { return true }, time.Minute, 2, []ownedPort{stuck, fine})
	if res[fine] != "" || res[stuck] != portReasonUnaccepted || !slow[8080] || slow[9090] {
		t.Fatalf("%v, slow %v", res, slow)
	}
	if reads != portAcceptReadings || !slices.Equal(asked[0], []int{8080, 9090}) || !slices.Equal(asked[1], []int{8080}) {
		t.Fatalf("%d readings, asked %v", reads, asked)
	}
}

// Proves SPEC §6 on this machine's kernel: a connection that waits in its
// listener's queue, never accepted, is never another account's: the
// check refuses it as not taken in time (the kernel writes 0 for its
// owner) or, on a kernel that writes the listener's owner, passes it.
// Another number never passes.
func TestPortCheckNeverAccepted(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port
	me := uint32(os.Getuid())
	if me == 0 {
		t.Skip("run as root: the kernel's 0 would be this account's own number")
	}
	ok, reason := kernelCheck(port, me, time.Minute, readSocketTables)
	t.Logf("a listener that never accepts: own number %v, %q", ok, reason)
	if !ok && reason != portReasonUnaccepted {
		t.Errorf("own number: %v, %q; want passed or not taken in time", ok, reason)
	}
	if ok, reason := kernelCheck(port, me+1, time.Minute, readSocketTables); ok || reason == "" {
		t.Errorf("another number: %v, %q", ok, reason)
	}
}
