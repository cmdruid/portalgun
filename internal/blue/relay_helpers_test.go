package blue

import (
	"bufio"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// pebbleHost is the name under which blue's tests reach the test authority
// through the test relay: one its HTTPS certificate holds, which no
// resolver knows, so that a request that went any other way than through
// the relay would fail.
const pebbleHost = "pebble"

// testRelay is the gateway's CONNECT relay as D-12 describes it ("Proposed
// for phase P"), for blue's tests: it reads one CONNECT request, checks
// that its target is "<host>:443" for a host it routes, that its
// Proxy-Authorization is Basic, of the machine key and a signature, by
// that key, of relaySigned for the host, a minute within five of its own
// and a nonce it has not taken before, and then splices the connection to
// the host's real address. Every refusal is "407 credential" and a closed
// connection, as the gateway answers before a signature. (The gateway's own relay is
// red's, built apart; this one meets blue at the wire alone.)
type testRelay struct {
	t      testing.TB
	ln     net.Listener
	routes map[string]string // CONNECT host -> address to splice to

	key    atomic.Pointer[signed.PublicKey]
	refuse atomic.Bool

	mu       sync.Mutex
	accepted []string // the hosts of the CONNECTs carried
	refused  int
	auths    []string        // every Proxy-Authorization value received
	minutes  []int64         // the minute each carried CONNECT was signed for
	nonces   map[string]bool // the nonces taken
	wg       sync.WaitGroup
	// live are the connections being served, closed at the end of the
	// test: the library's pool keeps its idle ones open.
	live map[net.Conn]struct{}
	// open is how many CONNECTs are being carried now, maxOpen the most at
	// once.
	open, maxOpen int
}

// most returns the most CONNECTs carried at once.
func (r *testRelay) most() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.maxOpen
}

// startRelay starts a test relay on loopback routing each host of routes.
func startRelay(t testing.TB, routes map[string]string) *testRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &testRelay{t: t, ln: ln, routes: routes}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			if r.live == nil {
				r.live = make(map[net.Conn]struct{})
			}
			r.live[c] = struct{}{}
			r.mu.Unlock()
			r.wg.Go(func() {
				r.serve(c)
				r.mu.Lock()
				delete(r.live, c)
				r.mu.Unlock()
			})
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		r.mu.Lock()
		for c := range r.live {
			c.Close()
		}
		r.mu.Unlock()
		r.wg.Wait()
	})
	return r
}

// addr is the relay's address, as blue's Config.Relay.
func (r *testRelay) addr() netip.AddrPort {
	return netip.MustParseAddrPort(r.ln.Addr().String())
}

// setKey makes key the one machine key the relay accepts.
func (r *testRelay) setKey(key signed.PublicKey) { r.key.Store(&key) }

// counts returns how many CONNECTs the relay carried and refused.
func (r *testRelay) counts() (carried, refused int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.accepted), r.refused
}

func (r *testRelay) refuseOne(c net.Conn) {
	r.mu.Lock()
	r.refused++
	r.mu.Unlock()
	_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\nContent-Length: 11\r\n\r\ncredential\n")
}

func (r *testRelay) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(within))
	// The request's head is read within 8 KiB; what follows is spliced.
	lr := &io.LimitedReader{R: c, N: 8 << 10}
	br := bufio.NewReader(lr)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	lr.N = math.MaxInt64
	auth := req.Header.Get("Proxy-Authorization")
	r.mu.Lock()
	r.auths = append(r.auths, auth)
	r.mu.Unlock()
	host, port, err := net.SplitHostPort(req.RequestURI)
	to, routed := r.routes[host]
	if r.refuse.Load() || req.Method != http.MethodConnect || err != nil || port != "443" || !routed || req.Host != req.RequestURI {
		r.refuseOne(c)
		return
	}
	m, ok := r.check(auth, host)
	if !ok {
		r.refuseOne(c)
		return
	}
	up, err := net.DialTimeout("tcp", to, within)
	if err != nil {
		r.refuseOne(c)
		return
	}
	defer up.Close()
	r.mu.Lock()
	r.live[up] = struct{}{}
	r.accepted = append(r.accepted, host)
	r.minutes = append(r.minutes, m)
	r.open++
	r.maxOpen = max(r.maxOpen, r.open)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.open--
		r.mu.Unlock()
	}()
	_ = c.SetDeadline(time.Time{})
	if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

// check reads a Proxy-Authorization of "Basic <key:minute.nonce.signature>"
// and returns the minute, within five of the relay's own, whose relaySigned
// for host and the nonce the signature verifies under the machine key. It
// refuses a nonce it took before, as the gateway does.
func (r *testRelay) check(auth, host string) (int64, bool) {
	b64, ok := strings.CutPrefix(auth, "Basic ")
	if !ok {
		return 0, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return 0, false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	key := r.key.Load()
	if !ok || key == nil || user != key.String() {
		return 0, false
	}
	ms, rest, ok := strings.Cut(pass, ".")
	nonceText, sigText, ok2 := strings.Cut(rest, ".")
	m, err := strconv.ParseInt(ms, 10, 64)
	if !ok || !ok2 || err != nil || strconv.FormatInt(m, 10) != ms || len(nonceText) != 22 || len(sigText) != 86 {
		return 0, false
	}
	if now := unixMinute(time.Now()); m < now-5 || m > now+5 {
		return 0, false
	}
	nb, ok := signed.DecodeText(nonceText)
	if !ok || len(nb) != relayNonceSize {
		return 0, false
	}
	sig, ok := signed.DecodeText(sigText)
	pub, ok2 := signed.DecodeText(key.String())
	if !ok || !ok2 || !ed25519.Verify(ed25519.PublicKey(pub), relaySigned(host, m, relayNonce(nb)), sig) {
		return 0, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.nonces == nil {
		r.nonces = make(map[string]bool)
	}
	if r.nonces[nonceText] {
		return 0, false
	}
	r.nonces[nonceText] = true
	return m, true
}

// relayedPebble starts the test authority, validating TLS-ALPN challenges
// at tlsPort, and a relay that routes pebbleHost to it. It returns the
// authority as blue's run reaches it (through the relay, by pebbleHost) and
// as setup reaches it (directly, by its address).
func relayedPebble(t *testing.T, tlsPort int, dnsAddr string) (p *testutil.Pebble, relay *testRelay, run, setup Authority) {
	t.Helper()
	p, err := testutil.StartPebble(testutil.PebbleOptions{WorkDir: t.TempDir(), TLSPort: tlsPort, DNSAddr: dnsAddr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("pebble log:\n%s", p.Log())
		}
		p.Stop()
	})
	u, err := url.Parse(p.DirectoryURL)
	if err != nil {
		t.Fatal(err)
	}
	relay = startRelay(t, map[string]string{pebbleHost: u.Host})
	run = Authority{DirectoryURL: "https://" + pebbleHost + u.Path, Roots: p.APIRoots, Profile: "shortlived"}
	setup = Authority{DirectoryURL: p.DirectoryURL, Roots: p.APIRoots, Profile: "shortlived"}
	return p, relay, run, setup
}

// confinedProbe is a self-test send of a unit that confines the network:
// refused, and nothing sent.
func confinedProbe(netip.AddrPort) error { return syscall.EPERM }
