package blue

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// relayedWorld is blue against the test authority, reached only through the
// test relay, with a public port whose connections are passed into the
// tunnel of the blue running last, as red would, and the test's own DNS.
type relayedWorld struct {
	t      *testing.T
	f      *fixture // the blue started last
	relay  *testRelay
	dns    *testutil.DNS
	pebble *testutil.Pebble
	runA   Authority
	setupA Authority
	cur    atomic.Pointer[fixture]
}

// startRelayedWorld starts the world and a blue in it with o, whose
// authority, relay and opened are set here.
func startRelayedWorld(t *testing.T, o fixtureOpts) *relayedWorld {
	t.Helper()
	dns, err := testutil.StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Stop() })
	// The test's public port: the authority validates here, and everything
	// arriving is passed into the tunnel, as red would.
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pebble, rel, runA, setupA := relayedPebble(t, public.Addr().(*net.TCPAddr).Port, dns.Addr)
	w := &relayedWorld{t: t, relay: rel, dns: dns, pebble: pebble, runA: runA, setupA: setupA}
	var relays sync.WaitGroup
	// Cleanups run last first: the connections end before blue's fixture
	// does.
	t.Cleanup(func() { public.Close(); relays.Wait() })
	go func() {
		for {
			c, err := public.Accept()
			if err != nil {
				return
			}
			f := w.cur.Load()
			if f == nil {
				c.Close()
				continue
			}
			relays.Go(func() { relay(f, c) })
		}
	}()
	w.start(o)
	return w
}

// start starts a blue in the world with o: on a new state directory with
// the account opened, or on o.state as it was left.
func (w *relayedWorld) start(o fixtureOpts) *fixture {
	w.t.Helper()
	o.opened, o.authority, o.setupAuthority, o.relay = o.state == nil, &w.runA, &w.setupA, w.relay
	f := startFixture(w.t, o)
	var err error
	if f.roots, err = w.pebble.IssuerRoots(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() {
		if w.t.Failed() {
			w.t.Logf("blue's log:\n%s", strings.Join(f.log.all(), "\n"))
		}
	})
	w.f = f
	w.cur.Store(f)
	return f
}

// Proves SPEC §5 "Certificates" ("Proposed for phase P", D-5, D-10, D-12):
// blue obtains a short-lived certificate for a static name from the
// authority, carrying its own certificate key, by answering the TLS-ALPN
// challenge through the tunnel; every request to the authority went through
// the gateway's relay, by address, as CONNECT pebble:443 with the machine
// key's signature, and blue dialled nothing else (the authority's name
// resolves nowhere, and the tunnel's dialer is asked for the gateway's
// address alone); the certificate library's challenge server was given an
// AF_UNIX listener whose path is unlinked, which still listens after two
// orders (Present, CleanUp, Present again) and is closed when Run ends; no
// TCP listener of blue's own appears, not beyond the machine, not on 443 or
// 80; it never reads standard input.
//
// Proves SPEC §4: the report after issuance holds the certificate's real
// expiry, from certmagic's events an attempt, and no failure.
func TestCertificateThroughTunnel(t *testing.T) {
	stdinUntouched := watchStdin(t)
	watch := watchListeners(t)

	w := startRelayedWorld(t, fixtureOpts{config: fastReports(50*time.Millisecond, time.Hour)})
	f := w.f

	svc := okService(t)
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)))
	testutil.Eventually(t, 25*time.Second, "certificate obtained", func() bool { return f.servingIs("app.example.test") })

	resp, err := f.client("app.example.test", true).Get("https://app.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello from the service" {
		t.Fatalf("status %d body %q", resp.StatusCode, body)
	}
	leaf := resp.TLS.PeerCertificates[0]
	fp, err := fingerprint(leaf.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if fp != f.keys.CertificateKeyFingerprint {
		t.Fatal("certificate does not carry blue's certificate key")
	}
	// The test authority's "shortlived" profile is 518 400 s (six days).
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	if d := life - 518400*time.Second; d < -time.Minute || d > time.Minute {
		t.Fatalf("certificate lifetime %v; want the shortlived profile's six days", life)
	}
	// The report after issuance holds the real certificate's expiry, an
	// attempt and no failure.
	f.waitReport("a report with the certificate", func(r *grant.Report) bool {
		c, ok := certFor(r, "app.example.test")
		return ok && c.NotAfter == leaf.NotAfter.Unix() && c.LastAttempt > 0 && c.Failures == 0 && c.LastError == ""
	})

	// The gateway's limits: the relay connections one order opened.
	firstOrder, _ := w.relay.counts()

	// A second order: the solver is presented a challenge again on the same
	// descriptor, which still listens after the first one's clean-up.
	m := currentMagic(t, f)
	chalFD := m.chal.fd
	if !isListening(chalFD) {
		t.Fatal("the challenge listener stopped listening after an order")
	}
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)), static("two.example.test", grant.AccessOpen, servicePort(t, svc)))
	testutil.Eventually(t, 25*time.Second, "second certificate obtained", func() bool { return f.servingIs("app.example.test", "two.example.test") })
	if !isListening(chalFD) {
		t.Fatal("the challenge listener stopped listening after a second order")
	}
	if m.listenHost != "fd/"+strconv.Itoa(chalFD) {
		t.Fatalf("ListenHost %q", m.listenHost)
	}
	// It is an AF_UNIX socket whose path no longer exists: nobody can
	// connect to it.
	sa, err := unix.Getsockname(chalFD)
	if err != nil {
		t.Fatal(err)
	}
	ua, ok := sa.(*unix.SockaddrUnix)
	if !ok || !strings.HasPrefix(ua.Name, f.blue.impl.cfg.State.Path()+"/") {
		t.Fatalf("the challenge listener is bound to %#v; want a path in the state directory", sa)
	}
	if _, err := os.Lstat(ua.Name); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the challenge listener's path is still there: %v", err)
	}

	// Every request to the authority went through the relay, for its one
	// host, with "Basic" of the machine key and an 86-character signature;
	// none was refused.
	carried, refused := w.relay.counts()
	if carried == 0 || refused != 0 {
		t.Fatalf("the relay carried %d and refused %d", carried, refused)
	}
	t.Logf("relay connections: %d for the first order, %d for the second", firstOrder, carried-firstOrder)
	if firstOrder > 4 || carried-firstOrder > 4 {
		t.Fatalf("relay connections: %d and %d for one order each; want at most 4", firstOrder, carried-firstOrder)
	}
	w.relay.mu.Lock()
	hosts, auths := append([]string{}, w.relay.accepted...), append([]string{}, w.relay.auths...)
	w.relay.mu.Unlock()
	for _, h := range hosts {
		if h != pebbleHost {
			t.Fatalf("the relay carried a CONNECT to %q", h)
		}
	}
	for _, a := range auths {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(a, "Basic "))
		user, pass, _ := strings.Cut(string(raw), ":")
		_, sig, _ := strings.Cut(pass, ".")
		if !strings.HasPrefix(a, "Basic ") || err != nil || user != f.keys.Portal.String() || len(sig) != 86 {
			t.Fatalf("Proxy-Authorization %q", a)
		}
	}
	if d := f.dialledOther(); len(d) != 0 {
		t.Fatalf("blue dialled %q besides the gateway", d)
	}

	f.cancel()
	select {
	case err := <-f.done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		f.done <- nil
	case <-time.After(within):
		t.Fatal("Run did not return")
	}
	if bad := watch.stop(); len(bad) > 0 {
		t.Fatalf("listeners blue must not open: %v", bad)
	}
	// Once Run has returned the descriptor is closed.
	m.chal.mu.Lock()
	closed := m.chal.fd == -1
	m.chal.mu.Unlock()
	if !closed {
		t.Fatal("the challenge listener is still open after Run")
	}
	if !stdinUntouched() {
		t.Fatal("something read standard input")
	}
}

func currentMagic(t *testing.T, f *fixture) *magic {
	t.Helper()
	f.blue.impl.mu.Lock()
	defer f.blue.impl.mu.Unlock()
	m, ok := f.blue.impl.certs.(*magic)
	if !ok {
		t.Fatal("certificate source is not certmagic's")
	}
	return m
}

// relay passes one connection into the tunnel as a browser stream, as red
// does, and copies both ways until either side ends.
func relay(f *fixture, c net.Conn) {
	defer c.Close()
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	s, err := f.red.Open(ctx, ap)
	if err != nil {
		return
	}
	defer s.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(s, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, s); done <- struct{}{} }()
	<-done
}

// watchStdin puts a pipe holding one byte on standard input (file
// descriptor 0, which certmagic's own copy of os.Stdin reads) for the rest
// of the test. The function it returns restores standard input and reports
// whether the byte is still there, that is, whether nothing read it.
func watchStdin(t *testing.T) func() bool {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	saved, err := syscall.Dup(0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Dup3(int(r.Fd()), 0, 0); err != nil {
		t.Fatal(err)
	}
	restored := false
	restore := func() {
		if !restored {
			restored = true
			_ = syscall.Dup3(saved, 0, 0)
			_ = syscall.Close(saved)
		}
	}
	t.Cleanup(func() { restore(); r.Close(); w.Close() })
	return func() bool {
		restore()
		w.Close()
		b, err := io.ReadAll(r)
		return err == nil && string(b) == "x"
	}
}

// listenerWatch samples this process's listening TCP sockets until stopped,
// and keeps every one that is not on a loopback address or is on port 443
// or 80.
type listenerWatch struct {
	stopCh chan struct{}
	done   chan struct{}

	mu   sync.Mutex
	bad  map[string]bool
	seen map[int]bool
}

func watchListeners(t *testing.T) *listenerWatch {
	t.Helper()
	w := &listenerWatch{stopCh: make(chan struct{}), done: make(chan struct{}), bad: map[string]bool{}, seen: map[int]bool{}}
	if err := w.sample(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(w.done)
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-w.stopCh:
				_ = w.sample()
				return
			case <-tick.C:
				_ = w.sample()
			}
		}
	}()
	t.Cleanup(func() { w.stop() })
	return w
}

func (w *listenerWatch) stop() []string {
	select {
	case <-w.stopCh:
	default:
		close(w.stopCh)
	}
	<-w.done
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for k := range w.bad {
		out = append(out, k)
	}
	return out
}

func (w *listenerWatch) sawPort(port int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seen[port]
}

func (w *listenerWatch) sample() error {
	ls, err := ownListeners()
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, l := range ls {
		w.seen[l.port] = true
		if !l.loopback || l.port == 443 || l.port == 80 {
			w.bad[l.String()] = true
		}
	}
	return nil
}

type listenSocket struct {
	addr     string
	port     int
	loopback bool
}

func (l listenSocket) String() string { return l.addr + ":" + strconv.Itoa(l.port) }

// ownListeners lists the listening TCP sockets of this process: the socket
// inodes among its open files, matched against /proc/self/net/tcp and tcp6.
func ownListeners() ([]listenSocket, error) {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return nil, err
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		link, err := os.Readlink("/proc/self/fd/" + fd.Name())
		if err != nil {
			continue
		}
		if strings.HasPrefix(link, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	var out []listenSocket
	for _, file := range []string{"/proc/self/net/tcp", "/proc/self/net/tcp6"} {
		fh, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(fh)
		sc.Scan() // header
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 10 || fields[3] != "0A" || !inodes[fields[9]] {
				continue
			}
			l, err := parseProcAddr(fields[1])
			if err != nil {
				fh.Close()
				return nil, err
			}
			out = append(out, l)
		}
		fh.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// parseProcAddr reads "HEXADDR:HEXPORT" as /proc/net/tcp writes it: the
// address in 32-bit words of host (little-endian) order.
func parseProcAddr(s string) (listenSocket, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return listenSocket{}, fmt.Errorf("bad address")
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return listenSocket{}, err
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return listenSocket{}, fmt.Errorf("bad address")
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	a, _ := netip.AddrFromSlice(raw)
	a = a.Unmap()
	return listenSocket{addr: a.String(), port: int(p), loopback: a.IsLoopback()}, nil
}
