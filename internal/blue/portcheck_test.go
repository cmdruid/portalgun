package blue

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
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

// Most tests of this file run against the kernel of the machine they run
// on, in one account: they open real sockets and ask the real kernel, its
// answers relabelled as the accounts the test plays.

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

// Proves SPEC §6 (review of phase B), against the kernel of this machine:
// no other socket can bind the address and port of a listener on
// 127.0.0.1, so none can take blue's connection while the owner's listener
// stands. Shown in one account: a second socket on 127.0.0.1:P, with
// SO_REUSEPORT or without, and one on 0.0.0.0:P, are refused as the address
// in use. (The kernel shares a port with SO_REUSEPORT only between sockets
// of one account, and only when the first set it too, which this listener
// did not.)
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

// backlogZero listens on 127.0.0.1:port (0 for one the system chooses) with
// a queue of connections waiting to be accepted of one: once one waits, the
// kernel drops every later opening. It reports false if the port cannot be
// bound. The listener is closed when the test ends.
func backlogZero(t *testing.T, port int) (net.Listener, bool) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		unix.Close(fd)
		return nil, false
	}
	if err := unix.Listen(fd, 0); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), "listener")
	ln, err := net.FileListener(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln, true
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"),
// against the kernel of this machine: the connection opened to judge a
// port has a limit of its own: to a listener whose queue is full and never
// accepts, the opening is dropped and refused within it.
func TestOpeningQueueFull(t *testing.T) {
	ln, _ := backlogZero(t, 0)
	port := ln.Addr().(*net.TCPAddr).Port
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
	o := ownedDialer{dial: dialLoopback, peerOf: kernelPeer(time.Now), now: time.Now, after: machineAfter, connectWait: 200 * time.Millisecond}
	start := time.Now()
	c, why := o.open(context.Background(), port, uint32(os.Getuid()), true)
	t.Logf("a full queue after %d connections: %v %q in %v", len(held), c != nil, why, time.Since(start))
	if c != nil || (why != ownedReasonNoTaker && why != ownedReasonUnaccepted) {
		t.Errorf("own number: %v, %q; want refused", c != nil, why)
	}
}

// Proves SPEC §6 (review of phase B): blue makes its connection and asks
// the kernel without the lock that the acceptance of grants and the making
// of links take: a link is made while a request's connection is still being
// made.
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

// relabelled plays the kernel's real answers with their owners renamed: a
// socket of this test's account is the owner's (ownerUID), and while steal
// is set a socket on a port in stolen is another account's (otherUID).
type relabelled struct {
	steal  atomic.Bool
	stolen sync.Map // port -> true
}

func (r *relabelled) peerOf(local, remote netip.AddrPort) (Peer, error) {
	p, err := kernelPeer(time.Now)(local, remote)
	if err != nil || p.UID != uint32(os.Getuid()) {
		return p, err
	}
	p.UID = ownerUID
	if _, ok := r.stolen.Load(int(remote.Port())); ok && r.steal.Load() {
		p.UID = otherUID
	}
	return p, nil
}

// startRelabelled is a mapWorld on the kernel of this machine: real
// connections, and the real answers relabelled by r.
func startRelabelled(t *testing.T, r *relabelled) *mapWorld {
	t.Helper()
	return startMaps(t, func(o *fixtureOpts) {
		base := o.config
		o.config = func(c *Config) {
			base(c)
			c.DialPort = nil
			c.PeerOf = r.peerOf
		}
	})
}

// answering serves every request on 127.0.0.1:port with body, until stop is
// called. It reports false if the port cannot be listened on.
func answering(t *testing.T, port int, body string) (stop func(), ok bool) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return nil, false
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})}
	go func() { _ = srv.Serve(ln) }()
	var once sync.Once
	stop = func() { once.Do(func() { srv.Close() }) }
	t.Cleanup(stop)
	return stop, true
}

// squatter is another account's socket on a port: it accepts every
// connection, reads all it is sent, and counts it.
type squatter struct {
	got      atomic.Int64 // bytes received
	accepted atomic.Int64
	ended    atomic.Int64 // connections closed by the other end
}

// squat runs a squatter on ln until the test ends.
func squat(t *testing.T, ln net.Listener) *squatter {
	t.Helper()
	s := &squatter{}
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			wg.Go(func() {
				_ = c.SetReadDeadline(time.Now().Add(within))
				n, _ := io.Copy(io.Discard, c)
				s.got.Add(n)
				c.Close()
				s.ended.Add(1)
			})
		}
	})
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return s
}

// gotNothing fails the test unless every connection the squatter accepted
// has been closed with nothing sent on it.
func (s *squatter) gotNothing(t *testing.T) {
	t.Helper()
	testutil.Eventually(t, within, "the squatter's connections closed", func() bool { return s.ended.Load() == s.accepted.Load() })
	if n := s.got.Load(); n != 0 {
		t.Fatalf("the squatter received %d bytes of the name's traffic", n)
	}
}

// squatWorld is a relabelled mapWorld whose grant has a block of four free
// ports at base, randA mapped to base by the wildcard's account while its
// service answers "ok" there.
func squatWorld(t *testing.T) (*mapWorld, *relabelled, int, func()) {
	t.Helper()
	r := &relabelled{}
	w := startRelabelled(t, r)
	if _, err := kernelPeer(time.Now)(testBlueEnd, testServiceEnd); errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	for base := 21000; base < 31000; base += 7 {
		stop, ok := answering(t, base, "ok")
		if !ok {
			continue
		}
		free := true
		for i := 1; i <= 3 && free; i++ {
			ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(base+i))
			if err != nil {
				free = false
				continue
			}
			ln.Close()
		}
		if !free {
			stop()
			continue
		}
		w.sendWild(wildGrant(base, w.fixedPort, randA, randB))
		w.waitAccepted()
		if err := w.blue.Map(ownerUID, mustName(t, randA), base); err != nil {
			t.Fatal(err)
		}
		if code, body := w.bodyOf(t, randA); code != 200 || body != "ok" {
			t.Fatalf("before: %d %q", code, body)
		}
		return w, r, base, stop
	}
	t.Fatal("no free block")
	return nil, nil, 0, nil
}

// mappedA reports whether randA is still mapped.
func (w *mapWorld) mappedA(t *testing.T) bool {
	return slices.ContainsFunc(w.mapped(), func(m mapping) bool { return m.name == mustName(t, randA) })
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"),
// against the kernel of this machine (the review of phase C, inverted):
// while the owner's service is down, an account that binds its port gets
// nothing: every request to the name is refused with blue's 502, and not a
// byte is written to the squatter's socket; the mapping stays, and
// "owner taken" is raised; when the owner's service is back the name is
// served again.
func TestSquatDuringRestart(t *testing.T) {
	w, r, base, stopOwner := squatWorld(t)
	stopOwner() // the owner's service restarts
	r.stolen.Store(base, true)
	r.steal.Store(true)
	ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(base))
	if err != nil {
		t.Fatal("the other account could not bind the port")
	}
	s := squat(t, ln)
	for range 3 {
		if code, body := w.bodyOf(t, randA); code != http.StatusBadGateway || body != bodyBadGateway {
			t.Fatalf("with the port squatted: %d %q", code, body)
		}
	}
	s.gotNothing(t)
	if s.accepted.Load() == 0 {
		t.Fatal("the squatter never took blue's connection: the test proves nothing")
	}
	if !w.mappedA(t) {
		t.Fatal("the squatter ended the owner's mapping")
	}
	if raised(w.log, alarmOwner, ownerWordTaken+" "+randA) != 1 {
		t.Fatalf("the alarm: %q", w.log.all())
	}
	// The squatter goes; the owner's service comes back.
	ln.Close()
	r.steal.Store(false)
	if _, ok := answering(t, base, "ok"); !ok {
		t.Fatal("the owner could not bind its port again")
	}
	if code, body := w.bodyOf(t, randA); code != 200 || body != "ok" {
		t.Fatalf("the owner back: %d %q", code, body)
	}
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"),
// against the kernel of this machine (the review of phase C, inverted):
// there is no pass to dodge: an account that lets go of the port and binds
// it again, time after time, gets nothing each time it holds it, and the
// owner's mapping stays.
func TestSquatterCannotDodge(t *testing.T) {
	w, r, base, stopOwner := squatWorld(t)
	stopOwner()
	r.stolen.Store(base, true)
	r.steal.Store(true)
	for i := range 3 {
		ln, err := net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(base))
		if err != nil {
			t.Fatal("the other account could not bind the port")
		}
		s := squat(t, ln)
		code, body := w.bodyOf(t, randA)
		if code != http.StatusBadGateway || body != bodyBadGateway {
			t.Fatalf("round %d: %d %q", i, code, body)
		}
		s.gotNothing(t)
		ln.Close()
		if !w.mappedA(t) {
			t.Fatalf("round %d: the mapping ended", i)
		}
	}
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"),
// against the kernel of this machine (the review of phase C, inverted): an
// account that keeps the port with a full queue, so that blue's connection
// waits, and accepts it later, gets nothing either: the request is refused
// within the connection's own limits, nothing is written to its socket, and
// the mapping stays.
func TestSquatterKeepsThePort(t *testing.T) {
	w, r, base, stopOwner := squatWorld(t)
	stopOwner()
	r.stolen.Store(base, true)
	r.steal.Store(true)
	ln, ok := backlogZero(t, base)
	if !ok {
		t.Fatal("the other account could not bind the port")
	}
	// A connection of its own fills the queue.
	filler, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(base))
	if err != nil {
		t.Fatal(err)
	}
	defer filler.Close()
	type answer struct {
		code int
		body string
	}
	got := make(chan answer, 1)
	start := time.Now()
	go func() {
		rc := w.rawTo(t, randA)
		rc.write(request("GET", randA, "/", ""))
		resp, body := rc.response("GET")
		got <- answer{resp.StatusCode, body}
	}()
	// Then it accepts: its filler, and blue's connection if it came; and
	// reads what it is sent.
	s := squat(t, ln)
	var a answer
	testutil.Eventually(t, within, "the request answered", func() bool {
		select {
		case a = <-got:
			return true
		default:
			return false
		}
	})
	took := time.Since(start)
	filler.Close()
	t.Logf("a squatter with a full queue: %d %q in %v, %d accepted", a.code, a.body, took, s.accepted.Load())
	if a.code != http.StatusBadGateway || a.body != bodyBadGateway {
		t.Fatalf("%d %q", a.code, a.body)
	}
	if took > defaultConnectWait+peerAcceptWait+2*time.Second {
		t.Errorf("the request took %v", took)
	}
	s.gotNothing(t)
	if !w.mappedA(t) {
		t.Fatal("the mapping ended")
	}
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"):
// the check in the dial judges every request only because the forwarder
// never keeps a connection to a service for a second request: keep-alives
// stay off, and two requests on one browser connection to a name with an
// owner are two connections to the service, each asked about.
func TestForwarderKeepsNoConnection(t *testing.T) {
	f := newForwarder(slog.New(slog.DiscardHandler), Config{}.limits(), time.Now, machineAfter, nil)
	if tr, ok := f.proxy.Transport.(*http.Transport); !ok || !tr.DisableKeepAlives {
		t.Fatal("the forwarder's transport keeps connections")
	}
	var mu sync.Mutex
	asked := map[uint16]bool{}
	var w *mapWorld
	w = startMaps(t, func(o *fixtureOpts) {
		base := o.config
		o.config = func(c *Config) {
			base(c)
			c.PeerOf = func(local, remote netip.AddrPort) (Peer, error) {
				mu.Lock()
				asked[local.Port()] = true
				mu.Unlock()
				return w.peerOf(local, remote)
			}
		}
	})
	rc := w.rawTo(t, fixedOpen)
	for range 2 {
		rc.write(request("GET", fixedOpen, "/", ""))
		if resp, body := rc.response("GET"); resp.StatusCode != http.StatusOK || body != "ok" {
			t.Fatalf("%d %q", resp.StatusCode, body)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 2 {
		t.Fatalf("two requests asked about %d connections", len(asked))
	}
}

// Proves SPEC §8 ("Proposed: the owner is checked at every connection"): a grant that brings a name with an owner to a port another account holds is never served to that account, from its first request: there is no pass to wait for (review of phase C, "judged first", now subsumed).
func TestNewGrantOwnedNameJudgedFirst(t *testing.T) {
	w := startMaps(t, nil)
	var hits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = rw.Write([]byte("stolen"))
	}))
	t.Cleanup(other.Close)
	taken := servicePort(t, other)
	w.listen(taken, otherUID)
	g := wildGrant(w.port, w.fixedPort)
	g.Entries[0] = fixedEntry(fixedOpen, taken)
	w.sendWild(g)
	w.waitAccepted()
	w.refusedAsNotOwners(t, fixedOpen, ownedReasonNotYours)
	if hits.Load() != 0 {
		t.Fatal("the other account's service received the name's request")
	}
}
