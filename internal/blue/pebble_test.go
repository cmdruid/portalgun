package blue

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §5 "Certificates": blue obtains a short-lived certificate for
// a static name from the authority, carrying its own certificate key, by
// answering the TLS-ALPN challenge through the tunnel, and neither it nor
// the certificate library opens a listener while doing it: not beyond the
// machine, not on 443 or 80, and not on the loopback port blue keeps taken,
// which refuses connections; it never reads standard input.
//
// Proves SPEC §4: the report after issuance holds the certificate's real
// expiry, from certmagic's events an attempt, and no failure.
func TestCertificateThroughTunnel(t *testing.T) {
	stdinUntouched := watchStdin(t)
	watch := watchListeners(t)

	dns, err := testutil.StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Stop()

	// The test's public port: the authority validates here, and everything
	// arriving is passed into the tunnel, as red would.
	public, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer public.Close()

	pebble, err := testutil.StartPebble(testutil.PebbleOptions{
		WorkDir: t.TempDir(),
		TLSPort: public.Addr().(*net.TCPAddr).Port,
		DNSAddr: dns.Addr,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pebble.Stop()
	defer func() {
		if t.Failed() {
			t.Logf("pebble log:\n%s", pebble.Log())
		}
	}()

	f := startFixture(t, fixtureOpts{opened: true, authority: &Authority{
		DirectoryURL: pebble.DirectoryURL,
		Roots:        pebble.APIRoots,
		Profile:      "shortlived",
	}, config: fastReports(50*time.Millisecond, time.Hour)})
	if f.roots, err = pebble.IssuerRoots(); err != nil {
		t.Fatal(err)
	}

	var relays sync.WaitGroup
	defer relays.Wait()
	defer public.Close()
	go func() {
		for {
			c, err := public.Accept()
			if err != nil {
				return
			}
			relays.Add(1)
			go func() {
				defer relays.Done()
				relay(f, c)
			}()
		}
	}()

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

	// The port blue keeps taken is not one anybody can connect to, and
	// nobody else can bind it while blue runs.
	m := currentMagic(t, f)
	held := net.JoinHostPort("127.0.0.1", strconv.Itoa(m.held.port))
	if c, err := net.DialTimeout("tcp", held, within); err == nil {
		c.Close()
		t.Fatal("the held port accepted a connection")
	} else if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dialling the held port: %v; want connection refused", err)
	}
	if ln, err := net.Listen("tcp", held); err == nil {
		ln.Close()
		t.Fatal("the held port could be bound by another socket")
	} else if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("binding the held port: %v; want address in use", err)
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
	if watch.sawPort(m.held.port) {
		t.Fatal("something listened on the held port")
	}
	// Once Run has returned the port is free again.
	ln, err := net.Listen("tcp", held)
	if err != nil {
		t.Fatalf("the held port was not released: %v", err)
	}
	ln.Close()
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
