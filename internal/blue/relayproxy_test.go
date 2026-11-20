package blue

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// The wire's test vector, as the gateway's side has it.
const (
	vectorHost   = "acme-v02.api.letsencrypt.org"
	vectorUnix   = 1795000000
	vectorMinute = 29916666
	vectorKey    = "ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ"
	vectorNonce  = "AAECAwQFBgcICQoLDA0ODw"
	vectorSig    = "kqhebsR-Ecc_KNifH_wjt-abcfp2jId-AhsPbzhRevYrDur8u7a4_CpvO8_OBgTIadG9hqXrzG_QZAJHJFSCBQ"
)

// vectorNonceBytes is the vector's nonce: the bytes 0 to 15.
func vectorNonceBytes() relayNonce {
	var n relayNonce
	for i := range n {
		n[i] = byte(i)
	}
	return n
}

func vectorPrivate() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestRelayWireVector(t *testing.T) {
	priv := vectorPrivate()
	relay := netip.MustParseAddrPort("192.0.2.10:80")
	for _, c := range []struct {
		host    string
		unix    int64
		message string
		url     string
	}{
		// Proves SPEC §10: the relay's credential is the machine key, then the minute, the nonce and the base64url Ed25519 signature of "portalgun-relay|<host>|<minute>|<nonce>", the gateway's vector.
		{vectorHost, vectorUnix, "portalgun-relay|acme-v02.api.letsencrypt.org|29916666|" + vectorNonce,
			"http://" + vectorKey + ":29916666." + vectorNonce + "." + vectorSig + "@192.0.2.10:80"},
		// Proves SPEC §10: the minute is floor(unix seconds / 60), the same for every second of it.
		{vectorHost, vectorUnix + 19, "portalgun-relay|acme-v02.api.letsencrypt.org|29916666|" + vectorNonce,
			"http://" + vectorKey + ":29916666." + vectorNonce + "." + vectorSig + "@192.0.2.10:80"},
	} {
		m := unixMinute(time.Unix(c.unix, 0))
		msg := relaySigned(c.host, m, vectorNonceBytes())
		if string(msg) != c.message {
			t.Fatalf("signed %q; want %q", msg, c.message)
		}
		if got := signed.EncodeText(priv.Public().(ed25519.PublicKey)); got != vectorKey {
			t.Fatalf("key %q", got)
		}
		u := relayProxyURL(relay, vectorKey, m, vectorNonceBytes(), ed25519.Sign(priv, msg))
		if u.String() != c.url {
			t.Fatalf("url %q; want %q", u.String(), c.url)
		}
	}
}

// Proves SPEC §5 ("Proposed for phase P"): what Go's transport sends the
// gateway for one request through the relay is exactly "CONNECT
// <host>:443 HTTP/1.1", a Host of the same, and one Proxy-Authorization:
// Basic, standard padded base64 of "<key>:<minute>.<nonce>.<signature>"
// (D-12).
func TestRelayWireOnTheConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan *http.Request, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err == nil {
			got <- req
		}
		_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\nContent-Length: 11\r\n\r\ncredential\n")
	}()
	priv := vectorPrivate()
	u := relayProxyURL(netip.MustParseAddrPort(ln.Addr().String()), vectorKey, vectorMinute, vectorNonceBytes(), ed25519.Sign(priv, relaySigned(vectorHost, vectorMinute, vectorNonceBytes())))
	tr := &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return u, nil }}
	defer tr.CloseIdleConnections()
	_, err = (&http.Client{Transport: tr, Timeout: within}).Get("https://" + vectorHost + "/directory")
	if err == nil {
		t.Fatal("a refused CONNECT gave a response")
	}
	req := <-got
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(vectorKey+":29916666."+vectorNonce+"."+vectorSig))
	if req.Method != "CONNECT" || req.RequestURI != vectorHost+":443" || req.Host != vectorHost+":443" || req.Proto != "HTTP/1.1" {
		t.Fatalf("request %s %s %s host %s", req.Method, req.RequestURI, req.Proto, req.Host)
	}
	if a := req.Header.Values("Proxy-Authorization"); len(a) != 1 || a[0] != wantAuth {
		t.Fatalf("Proxy-Authorization %q; want %q", a, wantAuth)
	}
}

func TestUnixMinute(t *testing.T) {
	for _, c := range []struct{ s, m int64 }{
		// Proves SPEC §5 ("Proposed for phase P"): the minute is floor(unix seconds / 60) (D-12).
		{0, 0}, {59, 0}, {60, 1}, {-1, -1}, {-60, -1}, {-61, -2}, {vectorUnix, vectorMinute},
	} {
		if got := unixMinute(time.Unix(c.s, 0)); got != c.m {
			t.Errorf("%d: %d; want %d", c.s, got, c.m)
		}
	}
}

// Proves SPEC §5: blue never gives a relay credential twice: each request
// for a new connection gets a credential of its own nonce, in the same
// minute and for the same host, and each verifies under the machine key.
func TestRelayCredentialFresh(t *testing.T) {
	relay := startRelay(t, nil)
	f := startFixture(t, fixtureOpts{
		authority: &Authority{DirectoryURL: "https://" + pebbleHost + "/dir", Profile: "shortlived"},
		relay:     relay,
	})
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitAccepted()
	iss := currentMagic(t, f).cfg.Issuers[0].(*certmagic.ACMEIssuer)
	seen := make(map[string]bool)
	for range 8 {
		req, _ := http.NewRequest("GET", "https://"+pebbleHost+"/dir", nil)
		u, err := iss.HTTPProxy(req)
		if err != nil {
			t.Fatal(err)
		}
		pass, _ := u.User.Password()
		if seen[pass] {
			t.Fatalf("the credential %q was given twice", pass)
		}
		seen[pass] = true
		ms, rest, _ := strings.Cut(pass, ".")
		nt, st, _ := strings.Cut(rest, ".")
		nb, ok := signed.DecodeText(nt)
		sig, ok2 := signed.DecodeText(st)
		m, err := strconv.ParseInt(ms, 10, 64)
		if !ok || !ok2 || err != nil || len(nb) != relayNonceSize {
			t.Fatalf("credential %q is not <minute>.<nonce>.<signature>", pass)
		}
		pub, _ := signed.DecodeText(f.keys.Portal.String())
		if !ed25519.Verify(ed25519.PublicKey(pub), relaySigned(pebbleHost, m, relayNonce(nb)), sig) {
			t.Fatalf("credential %q does not verify", pass)
		}
	}
}

func TestRelayHost(t *testing.T) {
	listed := []string{"acme-staging-v02.api.letsencrypt.org", vectorHost}
	for _, c := range []struct {
		url  string
		list []string
		ok   bool
	}{
		// Proves SPEC §5 ("Proposed for phase P"): a request to a listed authority goes through the relay, with the host as the CONNECT host (D-12).
		{"https://acme-v02.api.letsencrypt.org/directory", listed, true},
		// Proves SPEC §5 ("Proposed for phase P"): port 443 written out is the same host (D-12).
		{"https://acme-v02.api.letsencrypt.org:443/acme/new-order", listed, true},
		// Proves SPEC §5 ("Proposed for phase P"): a host the grant in force does not list is refused (D-12.1).
		{"https://acme.example.test/directory", listed, false},
		// Proves SPEC §5 ("Proposed for phase P"): with no grant in force, nothing is listed and every request is refused (D-12.1).
		{"https://acme-v02.api.letsencrypt.org/directory", nil, false},
		// Proves SPEC §5 ("Proposed for phase P"): a port other than 443 is refused (D-12.3).
		{"https://acme-v02.api.letsencrypt.org:14000/directory", listed, false},
		// Proves SPEC §5 ("Proposed for phase P"): plain http is refused: TLS is end to end (D-12.1).
		{"http://acme-v02.api.letsencrypt.org/directory", listed, false},
		// Proves SPEC §5 ("Proposed for phase P"): the host is canonical: no capital (D-12.2).
		{"https://ACME-v02.api.letsencrypt.org/directory", listed, false},
		// Proves SPEC §5 ("Proposed for phase P"): the host is canonical: no trailing dot (D-12.2).
		{"https://acme-v02.api.letsencrypt.org./directory", listed, false},
		// Proves SPEC §5 ("Proposed for phase P"): an address is never a CONNECT host (D-12.2).
		{"https://192.0.2.1/directory", []string{"192.0.2.1"}, false},
		// Proves SPEC §5 ("Proposed for phase P"): an address is never a CONNECT host (D-12.2).
		{"https://[2001:db8::1]/directory", []string{"2001:db8::1"}, false},
		// Proves SPEC §5 ("Proposed for phase P"): a request carrying user information is refused.
		{"https://u:p@acme-v02.api.letsencrypt.org/directory", listed, false},
	} {
		u, err := url.Parse(c.url)
		if err != nil {
			t.Fatal(err)
		}
		host, ok := relayHost(u, c.list)
		if ok != c.ok || (ok && host != u.Hostname()) {
			t.Errorf("%s: %q %v; want %v", c.url, host, ok, c.ok)
		}
	}
}

// Proves SPEC §5 ("Proposed for phase P"): the certificate library's proxy
// is blue's relay and nothing else: with HTTPS_PROXY, HTTP_PROXY,
// ALL_PROXY and NO_PROXY set (both spellings), a listed host is sent to the
// relay with a credential, an unlisted host is refused with an error,
// never a direct connection; and setup's and wildcard-issuer's client
// takes no proxy at all (D-12).
func TestNoProxyFromEnvironment(t *testing.T) {
	for _, v := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(v, "http://192.0.2.99:3128")
	}
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "*")
	relay := startRelay(t, nil)
	f := startFixture(t, fixtureOpts{
		authority: &Authority{DirectoryURL: "https://" + pebbleHost + "/dir", Profile: "shortlived"},
		relay:     relay,
	})
	f.sendGrant(static("app.example.test", grant.AccessOpen, 8080))
	f.waitAccepted()
	m := currentMagic(t, f)
	for _, cfg := range []*certmagic.Config{m.cfg, m.dnsCfg} {
		iss := cfg.Issuers[0].(*certmagic.ACMEIssuer)
		req, _ := http.NewRequest("GET", "https://"+pebbleHost+"/dir", nil)
		u, err := iss.HTTPProxy(req)
		if err != nil || u == nil || u.Host != relay.addr().String() || u.User.Username() != f.keys.Portal.String() {
			t.Fatalf("proxy %v, %v; want the relay", u, err)
		}
		req, _ = http.NewRequest("GET", "https://acme.example.test/dir", nil)
		if u, err := iss.HTTPProxy(req); err == nil || u != nil {
			t.Fatalf("proxy for an unlisted host %v, %v; want an error", u, err)
		}
	}
	tr := authorityHTTPClient(nil).Transport.(limitedTransport).rt.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("setup's client has a proxy function")
	}
}

// Proves SPEC §5 ("Proposed for phase P"): with no relay address no
// request leaves (D-12: no fallback to a direct connection).
func TestNoRelayNoRequest(t *testing.T) {
	p := &portal{}
	req, _ := http.NewRequest("GET", "https://"+pebbleHost+"/dir", nil)
	if u, err := p.relayProxy(req); !errors.Is(err, errNoRelay) || u != nil {
		t.Fatalf("%v, %v", u, err)
	}
}

func TestNetworkConfined(t *testing.T) {
	eperm, unreach, noafs := syscall.EPERM, syscall.ENETUNREACH, syscall.EAFNOSUPPORT
	for _, c := range []struct {
		name     string
		v4, v6   error
		confined bool
	}{
		// Proves SPEC §9 ("Proposed for phase P"): both sends refused with EPERM: the unit confines the network (D-14).
		{"both refused", eperm, eperm, true},
		// Proves SPEC §9 ("Proposed for phase P"): ENETUNREACH on the IPv6 send alone is a host with no IPv6, not a failure (D-14).
		{"no IPv6 route", eperm, unreach, true},
		// Proves SPEC §9 ("Proposed for phase P"): no IPv6 in the kernel is a host with no IPv6, not a failure (D-14).
		{"no IPv6 at all", eperm, noafs, true},
		// Proves SPEC §9 ("Proposed for phase P"): a send that succeeds means the unit does not confine the network (D-14).
		{"both sent", nil, nil, false},
		// Proves SPEC §9 ("Proposed for phase P"): a send that succeeds on either means the unit does not confine the network (D-14).
		{"IPv4 sent", nil, eperm, false},
		// Proves SPEC §9 ("Proposed for phase P"): a send that succeeds on either means the unit does not confine the network (D-14).
		{"IPv6 sent", eperm, nil, false},
		// Proves SPEC §9 ("Proposed for phase P"): IPv4 sent and no IPv6 is not confined (D-14).
		{"IPv4 sent, no IPv6", nil, unreach, false},
		// Proves SPEC §9 ("Proposed for phase P"): ENETUNREACH on IPv4 is not shown confined (D-14).
		{"IPv4 unreachable", unreach, eperm, false},
		// Proves SPEC §9 ("Proposed for phase P"): any other error is not shown confined (D-14).
		{"IPv4 other error", syscall.EACCES, eperm, false},
		// Proves SPEC §9 ("Proposed for phase P"): any other error is not shown confined (D-14).
		{"IPv6 other error", eperm, syscall.EACCES, false},
		// Proves SPEC §9 ("Proposed for phase P"): no IPv4 socket at all is not shown confined (D-14).
		{"no IPv4 socket", noafs, eperm, false},
	} {
		if got := networkConfined(c.v4, c.v6); got != c.confined {
			t.Errorf("%s: %v; want %v", c.name, got, c.confined)
		}
	}
	// The self-test sends to 192.0.2.1:9 and [2001:db8::1]:9, in that order.
	var to []string
	probeNetwork(func(d netip.AddrPort) error { to = append(to, d.String()); return eperm })
	if strings.Join(to, " ") != "192.0.2.1:9 [2001:db8::1]:9" {
		t.Fatalf("sent to %v", to)
	}
}

// Proves SPEC §9 ("Proposed for phase P"): on a host whose unit does not
// confine the network, Run of a machine set up without --allow-unconfined
// returns ErrUnconfined and has started nothing: no dial, no certificate
// source, no challenge listener (D-14).
func TestRunRefusesUnconfined(t *testing.T) {
	dir := newState(t)
	if _, err := initWithAccount(dir); err != nil {
		t.Fatal(err)
	}
	var dials, sources, sent atomic.Int64
	b, err := New(Config{
		State: dir, TunnelAddr: "192.0.2.10:443", TunnelName: mustName(t, testTunnel), AdminKey: newAdmin(t).Public(),
		Authority: Authority{DirectoryURL: "https://" + pebbleHost + "/dir", Profile: "shortlived"},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errTestUnreachable
		},
		SendProbe: func(netip.AddrPort) error { sent.Add(1); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	b.impl.newCerts = func(p *portal) (certSource, error) { sources.Add(1); return newMagic(p) }
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := b.Run(ctx); !errors.Is(err, ErrUnconfined) {
		t.Fatalf("Run: %v; want ErrUnconfined", err)
	}
	if sent.Load() != 2 || dials.Load() != 0 || sources.Load() != 0 {
		t.Fatalf("sent %d, dialled %d, certificate sources %d; want 2, 0, 0", sent.Load(), dials.Load(), sources.Load())
	}
	if ents, _ := os.ReadDir(dir.Path()); slicesHasPrefix(ents, "challenge-") {
		t.Fatal("a challenge listener was made")
	}
}

func slicesHasPrefix(ents []os.DirEntry, prefix string) bool {
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), prefix) {
			return true
		}
	}
	return false
}

// Proves SPEC §5 ("Proposed for phase P"): the challenge listener is an
// AF_UNIX socket in the state directory whose path is unlinked once it
// listens; the guard gives "fd/<n>" only for a listening stream socket, and
// ErrChallengeListener for a socket bound and not listening, a file, and a
// closed descriptor, so that the library is never given one it would panic
// on (D-5).
func TestChallengeListenerGuard(t *testing.T) {
	dir := t.TempDir()
	c, err := openChallengeListener(dir)
	if err != nil {
		t.Fatal(err)
	}
	host, err := c.listenHost()
	if err != nil || !strings.HasPrefix(host, "fd/") {
		t.Fatalf("%q, %v", host, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("the listener's path was left in the directory: %v", ents)
	}

	// A Unix socket bound and never listening.
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: filepath.Join(dir, "b")}); err != nil {
		t.Fatal(err)
	}
	notListening := &challengeListener{fd: fd}
	defer notListening.close()
	// A regular file.
	file, err := os.Create(filepath.Join(dir, "f"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	ffd, err := unix.Dup(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	aFile := &challengeListener{fd: ffd}
	defer aFile.close()
	closed, err := openChallengeListener(dir)
	if err != nil {
		t.Fatal(err)
	}
	closed.close()
	for name, l := range map[string]*challengeListener{"bound, not listening": notListening, "a file": aFile, "closed": closed} {
		if h, err := l.listenHost(); !errors.Is(err, ErrChallengeListener) {
			t.Errorf("%s: %q, %v; want ErrChallengeListener", name, h, err)
		}
	}
	c.close()
	c.close() // twice is safe
	if _, err := c.listenHost(); !errors.Is(err, ErrChallengeListener) {
		t.Fatal("a closed listener passed the guard")
	}
}

// Proves SPEC §5 ("Proposed for phase P") and AGENTS.md rule 2: the
// addresses the authority's directory gives are judged by relayHost, which
// never panics, and passes only an https address of a listed, canonical
// name that is not an address, on port 443 (D-12).
func FuzzRelayHost(f *testing.F) {
	for _, s := range []string{"https://pebble/dir", "https://pebble:443/x", "https://PEBBLE/", "https://pebble./", "https://192.0.2.1/", "http://pebble/", "https://u@pebble/", "https://[::1]:443/", "https://pebble:80/"} {
		f.Add(s)
	}
	list := []string{"192.0.2.1", pebbleHost}
	f.Fuzz(func(t *testing.T, s string) {
		u, err := url.Parse(s)
		if err != nil {
			return
		}
		host, ok := relayHost(u, list)
		if !ok {
			return
		}
		if host != pebbleHost || u.Scheme != "https" || (u.Port() != "" && u.Port() != "443") {
			t.Fatalf("%q passed as %q", s, host)
		}
	})
}
