package blue

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// In these tests k.example.test is a key name whose destination is the
// socket "svc" in a directory of sockets the test made, owned by this
// test's account (which is blue's own too: "pblue"); kp.example.test a key
// name on a port, and lk.example.test a name with both ways in, on the same
// port, both owned by svc (1001).
const (
	keySock      = "k.example.test"
	keyPort      = "kp.example.test"
	linkKey      = "lk.example.test"
	sockRoute    = "/v1/hook"
	portRoute    = "/v1/{x}"
	routeMaxBody = 64
)

// keyWorld is a blue portal serving the three names above.
type keyWorld struct {
	*fixture
	socks            *testSockets
	sockSvc, portSvc *linkService
	port             int
	// unixPeer, if set, plays the kernel's answers about Unix sockets.
	unixPeer atomic.Pointer[func(uint32, time.Duration) (UnixSocket, error)]
	// morePorts are other ports whose services are svc's, set before blue
	// is started.
	morePorts []int
	// foreign, while set, has the kernel say another account (65000)
	// accepted every connection to morePorts.
	foreign atomic.Bool
}

// keyedEntry is a static entry of mode with a key generation and a route
// of GET and POST up to routeMaxBody bytes, to port or socket, owned by
// account.
func keyedEntry(name string, mode grant.Mode, port int, socket string, account grant.Account, path string) grant.Entry {
	e := grant.Entry{
		Kind: grant.KindStatic, Name: name, Mode: mode, Port: port, Socket: socket,
		Account: &account, KeyGeneration: 1,
		Route: &grant.Route{Path: path, Methods: []string{"GET", "POST"}, MaxBody: routeMaxBody},
	}
	if mode.HasLink() {
		e.Generation = 1
	}
	return e
}

// entries are the world's grant entries, the socket's owned by sockOwner.
func (w *keyWorld) entries(sockOwner uint32) []grant.Entry {
	svc := grant.Account{Name: "svc", UID: ownerUID}
	return []grant.Entry{
		keyedEntry(keySock, grant.ModeKey, 0, "svc", grant.Account{Name: "pblue", UID: sockOwner}, sockRoute),
		keyedEntry(keyPort, grant.ModeKey, w.port, "", svc, portRoute),
		keyedEntry(linkKey, grant.ModeLinkKey, w.port, "", svc, sockRoute),
	}
}

func startKeys(t *testing.T) *keyWorld {
	t.Helper()
	w := newKeyWorld(t)
	w.fixture = startFixture(t, fixtureOpts{config: w.config})
	w.sendGrant(w.entries(w.socks.me)...)
	w.waitServing(keySock, keyPort, linkKey)
	return w
}

// newKeyWorld makes the world's services, the socket's and the port's, and
// no blue: the caller starts one (or several, one after the other, on the
// same state) with the configuration w.config.
func newKeyWorld(t *testing.T) *keyWorld {
	t.Helper()
	if _, err := kernelUnixPeer(time.Now)(1, peerAskLimit); errors.Is(err, errPeerAsk) {
		t.Skipf("the kernel cannot be asked here: %v", err)
	}
	w := &keyWorld{socks: newTestSockets(t), sockSvc: &linkService{}, portSvc: &linkService{}}
	ln := w.socks.listen(t, "svc", 0o660)
	srv := &http.Server{Handler: w.sockSvc}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	psrv := httptest.NewServer(w.portSvc)
	t.Cleanup(psrv.Close)
	w.port = servicePort(t, psrv)
	return w
}

// config is the world's configuration of blue.
func (w *keyWorld) config(c *Config) {
	real := kernelUnixPeer(time.Now)
	w.socks.config(c)
	c.ReportSoon = 10 * time.Millisecond
	// The ports' services run in this test's account; the grant gives
	// them to svc.
	c.PeerOf = func(local, remote netip.AddrPort) (Peer, error) {
		owners := map[int]uint32{w.port: ownerUID}
		for _, p := range w.morePorts {
			owners[p] = ownerUID
			if w.foreign.Load() {
				owners[p] = 65000
			}
		}
		return ownedPorts(owners)(local, remote)
	}
	c.UnixPeerOf = func(ino uint32, limit time.Duration) (UnixSocket, error) {
		if f := w.unixPeer.Load(); f != nil {
			return (*f)(ino, limit)
		}
		return real(ino, limit)
	}
}

// newKey makes a key for host as blue's own account.
func (w *keyWorld) newKey(t *testing.T, host string, ttl time.Duration, payload string) KeyMade {
	t.Helper()
	m, err := w.blue.NewKey(w.socks.me, mustName(t, host), ttl, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Key) != key.SecretLen || !hex32.MatchString(m.ID) {
		t.Fatalf("a key of the wrong form: %d characters, identifier %q", len(m.Key), m.ID)
	}
	return m
}

// rawAnswer sends one HTTP/1.1 request written out to host and returns the
// answer.
func (w *keyWorld) rawAnswer(t *testing.T, host, req, method string) (*http.Response, string) {
	t.Helper()
	rc := w.rawTo(t, host)
	rc.write(req)
	return rc.response(method)
}

// sawNothingOf fails the test if anything a service received holds text.
func sawNothingOf(t *testing.T, svc *linkService, text string) {
	t.Helper()
	svc.mu.Lock()
	defer svc.mu.Unlock()
	for _, s := range svc.seen {
		if strings.Contains(s.uri, text) || strings.Contains(s.host, text) {
			t.Fatalf("the service received it in its request line or host")
		}
		for k, v := range s.header {
			if strings.Contains(k, text) || strings.Contains(strings.Join(v, "\n"), text) {
				t.Fatalf("the service received it in %s", k)
			}
		}
	}
}

// wantKeyRefusal checks blue's one fixed refusal of a key name's request.
func wantKeyRefusal(t *testing.T, what string, resp *http.Response, body string) {
	t.Helper()
	if resp.StatusCode != http.StatusNotFound || body != bodyNotFound {
		t.Fatalf("%s: %d %q; want blue's 404", what, resp.StatusCode, body)
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("%s: the refusal's headers %v", what, resp.Header)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a program's request with a live
// key reaches the service behind a socket, over both protocols, with
// exactly the route's path and the query, X-Portalgun-Key and
// X-Portalgun-Payload set by blue alone, no Referer and no link headers;
// the answer carries Referrer-Policy: no-referrer; the key itself reaches
// the service nowhere, and blue's log holds neither the key nor the path.
func TestKeyRequestToSocket(t *testing.T) {
	for _, proto := range protocols {
		t.Run(proto.name, func(t *testing.T) {
			w := startKeys(t)
			made := w.newKey(t, keySock, 0, "tenant 7")
			if !made.Expires.IsZero() {
				t.Fatalf("a key of a name with no longest life expires at %v", made.Expires)
			}
			forged := http.Header{
				"Referer":             {"https://" + keySock + "/" + made.Key + sockRoute},
				"X-Portalgun-Key":     {"forged"},
				"X-Portalgun-Payload": {"forged"},
				"X-Portalgun-Link":    {"forged"},
				"X-Portalgun-Session": {"forged"},
				"Authorization":       {"Bearer service-token"},
			}
			resp, body := get(t, w.client(keySock, proto.h2), "https://"+keySock+"/"+made.Key+sockRoute+"?q=1", forged)
			if resp.StatusCode != http.StatusOK || body != "from the service" {
				t.Fatalf("with the key: %d %q", resp.StatusCode, body)
			}
			// Proves SPEC §6 ("Proposed for phase K"): [K-30] the answer asks the client not to send the address on.
			if v := resp.Header.Values("Referrer-Policy"); len(v) != 1 || v[0] != "no-referrer" {
				t.Fatalf("Referrer-Policy %q", v)
			}
			got := w.sockSvc.last(t)
			// Proves SPEC §6 ("Proposed for phase K"): [K-29] the service receives the route's path without the key, and the query.
			if got.uri != sockRoute+"?q=1" || got.host != keySock {
				t.Fatalf("the service saw %q for %q", got.uri, got.host)
			}
			// Proves SPEC §6 ("Proposed for phase K"): [K-29] X-Portalgun-Key is the key's identifier and X-Portalgun-Payload its payload, set by blue alone.
			if v := got.header.Values(headerKey); len(v) != 1 || v[0] != made.ID {
				t.Fatalf("X-Portalgun-Key %q; want the identifier", v)
			}
			if v := got.header.Values(headerPayload); len(v) != 1 || v[0] != "tenant 7" {
				t.Fatalf("X-Portalgun-Payload %q", v)
			}
			// Proves SPEC §6 ("Proposed for phase K"): [K-30, K-40] no Referer, and no link header.
			for _, h := range []string{"Referer", headerLink, headerSession} {
				if v, ok := got.header[http.CanonicalHeaderKey(h)]; ok {
					t.Fatalf("the service saw %s %q", h, v)
				}
			}
			// Every other header passes as it came.
			if got.header.Get("Authorization") != "Bearer service-token" {
				t.Fatal("Authorization did not pass")
			}
			// Proves SPEC §6 ("Proposed for phase K"): [K-28, K-87] the key reaches the service nowhere, nor does anything forged.
			sawNothingOf(t, w.sockSvc, made.Key)
			sawNothingOf(t, w.sockSvc, "forged")
			// A body within the route's largest passes.
			req, _ := http.NewRequest("POST", "https://"+keySock+"/"+made.Key+sockRoute, strings.NewReader("hello"))
			if resp, _ := do(t, w.client(keySock, proto.h2), req); resp.StatusCode != http.StatusOK {
				t.Fatalf("POST within the largest: %d", resp.StatusCode)
			}
			// Proves SPEC §6 ("Proposed for phase K"): [K-28, K-87] blue's log holds neither the key nor the path nor the query.
			for _, l := range w.log.all() {
				if strings.Contains(l, made.Key) || strings.Contains(l, sockRoute) || strings.Contains(l, "q=1") {
					t.Fatalf("log line repeats the request: %s", l)
				}
			}
			if !logged(w.log, "key made", "key="+made.ID) {
				t.Fatal("the key made is not logged by its identifier")
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-25, K-26, K-27, K-32, K-33,
// K-36, K-37] on a key name every request without a live key of the name,
// or outside its route, gets the one fixed refusal and the service is not
// contacted: no key, a revoked key, an expired key, another name's key,
// another path, the path in any other spelling (one whose decoded form
// would match included), the absolute form, another method, an upgrade.
// A body over the route's largest is refused with 413 and one of unknown
// length with 411, before a byte of it is read and with no 100 Continue.
// Blue's log holds no key and no path.
func TestKeyRefusals(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, keySock, 0, "").Key
	revoked := w.newKey(t, keySock, 0, "")
	if _, err := w.blue.RevokeKey(w.socks.me, mustName(t, keySock), revoked.ID); err != nil {
		t.Fatal(err)
	}
	other := w.newKey(t, keyPort, 0, "").Key
	line := func(target string) string {
		return "GET " + target + " HTTP/1.1\r\nHost: " + keySock + "\r\n\r\n"
	}
	expect := func(method, target, more string) string {
		return method + " " + target + " HTTP/1.1\r\nHost: " + keySock + "\r\nExpect: 100-continue\r\n" + more + "\r\n"
	}
	for _, tc := range []struct {
		what, req, method string
		code              int
		body              string
	}{
		{"no key", line(sockRoute), "GET", 404, bodyNotFound},
		{"not a key", line("/" + strings.Repeat("A", key.SecretLen) + sockRoute), "GET", 404, bodyNotFound},
		{"a revoked key", line("/" + revoked.Key + sockRoute), "GET", 404, bodyNotFound},
		// Proves SPEC §6 ("Proposed for phase K"): [K-26] another name's key is no key.
		{"another name's key", line("/" + other + sockRoute), "GET", 404, bodyNotFound},
		{"the key alone", line("/" + k), "GET", 404, bodyNotFound},
		{"another path", line("/" + k + "/v1/other"), "GET", 404, bodyNotFound},
		{"a longer path", line("/" + k + sockRoute + "/x"), "GET", 404, bodyNotFound},
		{"a trailing slash", line("/" + k + sockRoute + "/"), "GET", 404, bodyNotFound},
		{"another case", line("/" + k + "/v1/Hook"), "GET", 404, bodyNotFound},
		// Proves SPEC §6 ("Proposed for phase K"): [K-36] a path not in plainest form is refused though its decoded form matches.
		{"an escaped letter", line("/" + k + "/v1/hoo%6B"), "GET", 404, bodyNotFound},
		{"an escaped slash in the path", line("/" + k + "/v1%2Fhook"), "GET", 404, bodyNotFound},
		{"an escaped slash after the key", line("/" + k + "%2Fv1%2Fhook"), "GET", 404, bodyNotFound},
		{"a double slash", line("/" + k + "//v1/hook"), "GET", 404, bodyNotFound},
		{"a dot segment", line("/" + k + "/v1/./hook"), "GET", 404, bodyNotFound},
		{"a dot-dot segment", line("/" + k + "/v1/x/../hook"), "GET", 404, bodyNotFound},
		{"an escaped key", line(fmt.Sprintf("/%%%02X", k[0]) + k[1:] + sockRoute), "GET", 404, bodyNotFound},
		// Proves SPEC §6 ("Proposed for phase K"): [K-36] the absolute form is refused.
		{"the absolute form", line("https://" + keySock + "/" + k + sockRoute), "GET", 404, bodyNotFound},
		// Proves SPEC §6 ("Proposed for phase K"): [K-35] a method the route does not allow is refused.
		{"another method", "PUT /" + k + sockRoute + " HTTP/1.1\r\nHost: " + keySock + "\r\nContent-Length: 0\r\n\r\n", "PUT", 404, bodyNotFound},
		{"HEAD not allowed", "HEAD /" + k + sockRoute + " HTTP/1.1\r\nHost: " + keySock + "\r\n\r\n", "HEAD", 404, ""},
		// Proves SPEC §6 ("Proposed for phase K"): [K-37] an upgrade is refused.
		{"an upgrade", "GET /" + k + sockRoute + " HTTP/1.1\r\nHost: " + keySock +
			"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n", "GET", 404, bodyNotFound},
		{"Connection: upgrade alone", "GET /" + k + sockRoute + " HTTP/1.1\r\nHost: " + keySock + "\r\nConnection: upgrade\r\n\r\n", "GET", 404, bodyNotFound},
		// Proves SPEC §6 ("Proposed for phase K"): [K-27] a body over the route's largest is refused with 413, before it is read and with no 100 Continue.
		{"too large", expect("POST", "/"+k+sockRoute, "Content-Length: 65\r\n"), "POST", 413, bodyTooLarge},
		// Proves SPEC §6 ("Proposed for phase K"): [K-27] a body of undeclared length is refused with 411, before it is read and with no 100 Continue.
		{"chunked", expect("POST", "/"+k+sockRoute, "Transfer-Encoding: chunked\r\n"), "POST", 411, bodyLength},
	} {
		before := w.sockSvc.count()
		resp, body := w.rawAnswer(t, keySock, tc.req, tc.method)
		if resp.StatusCode != tc.code || body != tc.body {
			t.Fatalf("%s: %d %q; want %d %q", tc.what, resp.StatusCode, body, tc.code, tc.body)
		}
		if resp.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s: no Referrer-Policy", tc.what)
		}
		if w.sockSvc.count() != before {
			t.Fatalf("%s: the service was contacted", tc.what)
		}
	}
	// The same refusals over HTTP/2: no key, and a body of undeclared
	// length.
	h2 := w.client(keySock, true)
	resp, body := get(t, h2, "https://"+keySock+sockRoute, nil)
	wantKeyRefusal(t, "no key over HTTP/2", resp, body)
	pr, pw := io.Pipe()
	go func() { _, _ = pw.Write([]byte("x")); pw.Close() }()
	req, _ := http.NewRequest("POST", "https://"+keySock+"/"+k+sockRoute, pr)
	req.ContentLength = -1
	if resp, body := do(t, h2, req); resp.StatusCode != http.StatusLengthRequired || body != bodyLength {
		t.Fatalf("undeclared length over HTTP/2: %d %q", resp.StatusCode, body)
	}
	if w.sockSvc.count() != 0 {
		t.Fatalf("the service was contacted %d times", w.sockSvc.count())
	}

	// Proves SPEC §6 ("Proposed for phase K"): a key whose life has passed by blue's clock is no key.
	short := w.newKey(t, keySock, time.Minute, "")
	if short.Expires.IsZero() {
		t.Fatal("a key of a minute has no expiry")
	}
	if resp, _ := get(t, h2, "https://"+keySock+"/"+short.Key+sockRoute, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("the short key before its end: %d", resp.StatusCode)
	}
	w.clock.Advance(time.Minute + time.Second)
	before := w.sockSvc.count()
	resp, body = get(t, h2, "https://"+keySock+"/"+short.Key+sockRoute, nil)
	wantKeyRefusal(t, "an expired key", resp, body)
	if w.sockSvc.count() != before {
		t.Fatal("the service was contacted with an expired key")
	}
	// Proves SPEC §6 ("Proposed for phase K"): [K-28, K-87] no refusal logs the key or the path.
	for _, l := range w.log.all() {
		for _, s := range []string{k, revoked.Key, other, short.Key, "/v1/", "hook"} {
			if strings.Contains(l, s) {
				t.Fatalf("log line repeats the request: %s", l)
			}
		}
	}
	if !logged(w.log, "request answered by blue", "status=404", "rule="+ruleNoKey) ||
		!logged(w.log, "request answered by blue", "status=404", "rule="+ruleKeyRoute) {
		t.Fatal("the refusals are not logged by their rules")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-47, K-50, K-85] the owner of
// a socket is checked at every connection: with the entry's account set to
// another account than the one whose socket it is, every request is refused
// with blue's 502, the service never contacted, and "owner taken <name>"
// raised; the account changed ends the name's keys; with the right account
// it is served; and a kernel that says another account accepted refuses.
func TestKeySocketOwner(t *testing.T) {
	w := startKeys(t)
	name := mustName(t, keySock)
	w.newKey(t, keySock, 0, "")
	w.sendGrant(w.entries(65000)...)
	testutil.Eventually(t, within, "the keys of the changed entry ended", func() bool {
		ks, err := w.blue.Keys(w.socks.me, name)
		return err == nil && len(ks) == 0
	})
	k := w.newKey(t, keySock, 0, "").Key
	for range 2 {
		resp, body := w.rawAnswer(t, keySock, request("GET", keySock, "/"+k+sockRoute, ""), "GET")
		if resp.StatusCode != http.StatusBadGateway || body != bodyBadGateway {
			t.Fatalf("another account's socket: %d %q", resp.StatusCode, body)
		}
	}
	if w.sockSvc.count() != 0 {
		t.Fatal("the service was contacted for another account")
	}
	if !logged(w.log, "its connection was not accepted by the name's account", "name="+keySock, sockReasonNotYours) {
		t.Fatalf("the reason is not logged: %q", w.log.all())
	}
	if raised(w.log, alarmOwner, ownerWordTaken+" "+keySock) != 1 {
		t.Fatalf("the alarm: %q", w.log.all())
	}

	// The right account again: served.
	w.sendGrant(w.entries(w.socks.me)...)
	testutil.Eventually(t, within, "the keys of the other account ended", func() bool {
		ks, err := w.blue.Keys(w.socks.me, name)
		return err == nil && len(ks) == 0
	})
	k = w.newKey(t, keySock, 0, "").Key
	resp, _ := w.rawAnswer(t, keySock, request("GET", keySock, "/"+k+sockRoute, ""), "GET")
	if resp.StatusCode != http.StatusOK || w.sockSvc.count() != 1 {
		t.Fatalf("the owner's socket: %d, %d requests", resp.StatusCode, w.sockSvc.count())
	}

	// The kernel says the peer is another account's.
	real := kernelUnixPeer(time.Now)
	var mine atomic.Uint32
	played := func(ino uint32, limit time.Duration) (UnixSocket, error) {
		u, err := real(ino, limit)
		if mine.CompareAndSwap(0, ino) || ino == mine.Load() {
			return u, err
		}
		u.UID = 65000
		return u, err
	}
	w.unixPeer.Store(&played)
	resp, body := w.rawAnswer(t, keySock, request("GET", keySock, "/"+k+sockRoute, ""), "GET")
	if resp.StatusCode != http.StatusBadGateway || body != bodyBadGateway || w.sockSvc.count() != 1 {
		t.Fatalf("accepted by another account: %d %q, %d requests", resp.StatusCode, body, w.sockSvc.count())
	}
	if !logged(w.log, "its connection was not accepted by the name's account", "name="+keySock, ownedReasonNotYours) {
		t.Fatalf("the reason is not logged: %q", w.log.all())
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-42] the key rules do not
// depend on the destination's kind: a key name on a port is served the
// same, its route's path forwarded byte for byte, a character Go would
// escape included, and the raw query as it came; without a key, the one
// refusal and nothing reaches the service.
func TestKeyRequestToPort(t *testing.T) {
	w := startKeys(t)
	made := w.newKey(t, keyPort, 0, "p")
	resp, body := w.rawAnswer(t, keyPort, request("GET", keyPort, "/"+made.Key+portRoute+"?a=%zz&b", ""), "GET")
	if resp.StatusCode != http.StatusOK || body != "from the service" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("with the key: %d %q", resp.StatusCode, body)
	}
	got := w.portSvc.last(t)
	if got.uri != portRoute+"?a=%zz&b" || got.header.Get(headerKey) != made.ID || got.header.Get(headerPayload) != "p" {
		t.Fatalf("the service saw %q with %v", got.uri, got.header)
	}
	sawNothingOf(t, w.portSvc, made.Key)
	before := w.portSvc.count()
	for _, target := range []string{portRoute, "/" + made.Key + "/v1/%7Bx%7D"} {
		resp, body := w.rawAnswer(t, keyPort, request("GET", keyPort, target, ""), "GET")
		wantKeyRefusal(t, target, resp, body)
	}
	if w.portSvc.count() != before {
		t.Fatal("the service was contacted without a key")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-39, K-40] on a name with
// both ways in, a browser's link and session work as on a link name and
// the service is told by the link's headers; a program's key works and the
// service is told by the key's; a request with neither gets what a link
// name gives.
func TestLinkKeyName(t *testing.T) {
	w := startKeys(t)
	name := mustName(t, linkKey)
	m, err := w.blue.NewLink(w.socks.me, name, link.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	token := m.URL[len(m.URL)-link.SecretLen:]
	c := w.client(linkKey, false)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if resp, _ := send(t, c, "GET", m.URL, "", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("the link's page: %d", resp.StatusCode)
	}
	resp, _ := send(t, c, "POST", "https://"+linkKey+link.Path, "t="+token, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the confirmation: %d", resp.StatusCode)
	}
	cookie := sessionCookie(t, resp)
	resp, body := send(t, c, "GET", "https://"+linkKey+"/page", "", http.Header{"Cookie": {link.CookieName + "=" + cookie}})
	if resp.StatusCode != http.StatusOK || body != "from the service" {
		t.Fatalf("with the session: %d %q", resp.StatusCode, body)
	}
	got := w.portSvc.last(t)
	if got.header.Get(headerLink) != m.ID || got.header.Get(headerKey) != "" {
		t.Fatalf("the session's request told the service %v", got.header)
	}

	made := w.newKey(t, linkKey, 0, "prog")
	resp, body = get(t, w.client(linkKey, true), "https://"+linkKey+"/"+made.Key+sockRoute, nil)
	if resp.StatusCode != http.StatusOK || body != "from the service" {
		t.Fatalf("with the key: %d %q", resp.StatusCode, body)
	}
	got = w.portSvc.last(t)
	if got.uri != sockRoute || got.header.Get(headerKey) != made.ID || got.header.Get(headerPayload) != "prog" {
		t.Fatalf("the key's request: %q %v", got.uri, got.header)
	}
	for _, h := range []string{headerLink, headerSession} {
		if _, ok := got.header[h]; ok {
			t.Fatalf("the key's request carries %s", h)
		}
	}

	before := w.portSvc.count()
	resp, body = get(t, w.client(linkKey, false), "https://"+linkKey+sockRoute, nil)
	if resp.StatusCode != http.StatusUnauthorized || body != wantNoSession || resp.Header.Get(headerAnswer) != "session-required" {
		t.Fatalf("with neither: %d %q", resp.StatusCode, body)
	}
	if w.portSvc.count() != before {
		t.Fatal("the service was contacted with neither")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-70, K-71, K-20] keys are made,
// listed and revoked by the rule of links; a name that does not take keys
// is told as such only to root and blue's own account; a life over the
// name's longest and a payload not allowed are refused; a key revoked, or
// every key of a name, ends at once.
func TestKeyMethods(t *testing.T) {
	w := startKeys(t)
	me := w.socks.me
	sock, port := mustName(t, keySock), mustName(t, keyPort)
	// Proves SPEC §6 ("Proposed for phase K"): a name without key is not a key name, said only to the privileged.
	if _, err := w.blue.NewKey(me, mustName(t, "nothere.example.test"), 0, ""); !errors.Is(err, ErrNotKeyName) {
		t.Errorf("an unknown name, as blue: %v", err)
	}
	if _, err := w.blue.NewKey(4242, sock, 0, ""); !errors.Is(err, ErrKeyNotAllowed) {
		t.Errorf("another account: %v", err)
	}
	// svc (1001), the port names' account, may manage their keys, not the socket name's.
	if _, err := w.blue.NewKey(ownerUID, port, 0, ""); err != nil {
		t.Errorf("the name's account: %v", err)
	}
	if _, err := w.blue.NewKey(ownerUID, sock, 0, ""); !errors.Is(err, ErrKeyNotAllowed) {
		t.Errorf("another name's account: %v", err)
	}
	for _, tc := range []struct {
		ttl     time.Duration
		payload string
	}{{-time.Second, ""}, {time.Second / 2, ""}, {0, " lead"}, {0, "line\nbreak"}, {0, strings.Repeat("x", key.MaxPayload+1)}} {
		if _, err := w.blue.NewKey(me, sock, tc.ttl, tc.payload); !errors.Is(err, ErrKeyOptions) {
			t.Errorf("ttl %v payload of %d bytes: %v", tc.ttl, len(tc.payload), err)
		}
	}
	a := w.newKey(t, keySock, 0, "a")
	b := w.newKey(t, keySock, 0, "b")
	ks, err := w.blue.Keys(me, sock)
	if err != nil || len(ks) != 2 {
		t.Fatalf("the list: %v, %v", ks, err)
	}
	if _, err := w.blue.RevokeKey(me, sock, "00000000000000000000000000000000"); !errors.Is(err, ErrNoSuchKey) {
		t.Errorf("no such key: %v", err)
	}
	if _, err := w.blue.RevokeKey(me, port, a.ID); !errors.Is(err, ErrNoSuchKey) {
		t.Errorf("another name's key revoked by this name: %v", err)
	}
	if _, err := w.blue.RevokeKey(me, sock, a.ID); err != nil {
		t.Fatal(err)
	}
	resp, body := w.rawAnswer(t, keySock, request("GET", keySock, "/"+a.Key+sockRoute, ""), "GET")
	wantKeyRefusal(t, "a revoked key", resp, body)
	n, err := w.blue.RevokeKeys(me, sock)
	if err != nil || n.Keys != 1 || !n.Saved {
		t.Fatalf("revoke all: %+v, %v", n, err)
	}
	resp, body = w.rawAnswer(t, keySock, request("GET", keySock, "/"+b.Key+sockRoute, ""), "GET")
	wantKeyRefusal(t, "every key revoked", resp, body)
	if w.sockSvc.count() != 0 {
		t.Fatal("a revoked key reached the service")
	}

	// Proves SPEC §6 ("Proposed for phase K"): [K-10, K-71] a key's life is at most the name's longest; without one asked, it is that.
	g := w.entries(me)
	g[0].KeyMaxTTL = 3600
	w.sendGrant(g...)
	testutil.Eventually(t, within, "the longest life in force", func() bool {
		_, err := w.blue.NewKey(me, sock, 2*time.Hour, "")
		return errors.Is(err, ErrKeyOptions)
	})
	m := w.newKey(t, keySock, 0, "")
	if want := w.blue.impl.timeNow().Add(time.Hour); m.Expires.Sub(want).Abs() > 2*time.Second {
		t.Fatalf("a key of the longest life expires at %v; want about %v", m.Expires, want)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-6, K-7, K-19] a key lives
// under the entry it was made under: its key generation, its account, its
// mode and its destination's kind; a change of any of them is another entry
// (the keys end); a change of the port, of the socket's name, of the route
// or of the link generation is not.
func TestKeyEntryOf(t *testing.T) {
	acct := grant.Account{Name: "svc", UID: 1001}
	base := keyedEntry("a.example.test", grant.ModeKey, 8080, "", acct, "/x")
	g := &grant.Grant{Entries: []grant.Entry{base}}
	want := key.Entry{Generation: 1, Account: "svc", UID: 1001, Mode: "key", Dest: key.DestPort}
	if got := keyEntryOf(g, &g.Entries[0]); got != want {
		t.Fatalf("%+v; want %+v", got, want)
	}
	for _, tc := range []struct {
		what string
		edit func(*grant.Entry)
		same bool
	}{
		{"another port", func(e *grant.Entry) { e.Port = 9090 }, true},
		{"another route", func(e *grant.Entry) { e.Route = &grant.Route{Path: "/y", Methods: []string{"PUT"}} }, true},
		{"another longest life", func(e *grant.Entry) { e.KeyMaxTTL = 60 }, true},
		{"another key generation", func(e *grant.Entry) { e.KeyGeneration = 2 }, false},
		{"another account's number", func(e *grant.Entry) { e.Account = &grant.Account{Name: "svc", UID: 1002} }, false},
		{"another account's name", func(e *grant.Entry) { e.Account = &grant.Account{Name: "svd", UID: 1001} }, false},
		{"no account", func(e *grant.Entry) { e.Account = nil }, false},
		{"both ways in", func(e *grant.Entry) { e.Mode, e.Generation = grant.ModeLinkKey, 1 }, false},
		{"a socket", func(e *grant.Entry) { e.Port, e.Socket = 0, "svc" }, false},
	} {
		e := base
		tc.edit(&e)
		if same := keyEntryOf(g, &e) == want; same != tc.same {
			t.Errorf("%s: same entry %v; want %v", tc.what, same, tc.same)
		}
	}
	// A socket's name does not count, only that it is a socket.
	s1, s2 := base, base
	s1.Port, s1.Socket = 0, "one"
	s2.Port, s2.Socket = 0, "two"
	if keyEntryOf(g, &s1) != keyEntryOf(g, &s2) {
		t.Error("another socket's name is another entry")
	}
	// Only names that take keys are in the table of entries.
	open := static("o.example.test", grant.ModeOpen, 8081)
	lk := static("l.example.test", grant.ModeLink, 8082)
	g = &grant.Grant{Entries: []grant.Entry{base, lk, open}}
	if got := keyEntries(g); len(got) != 1 || got["a.example.test"] != want {
		t.Errorf("the table: %+v", got)
	}
	if len(keyEntries(nil)) != 0 {
		t.Error("no grant gives entries")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-27, K-35, K-37] a request with
// a live key passes only with the route's path byte for byte, one of its
// methods and no upgrade (else the one refusal, 404), a declared length
// (411), and a length at most the largest (413).
func TestKeyRoute(t *testing.T) {
	r := &grant.Route{Path: "/v1/hook", Methods: []string{"GET", "POST"}, MaxBody: 10}
	for _, tc := range []struct {
		what, path, method string
		upgrade            bool
		length             int64
		code               int
	}{
		{"passes", "/v1/hook", "GET", false, 0, 0},
		{"a body at the largest", "/v1/hook", "POST", false, 10, 0},
		{"another path", "/v1/hooks", "GET", false, 0, 404},
		{"no path", "", "GET", false, 0, 404},
		{"escaped", "/v1/hoo%6B", "GET", false, 0, 404},
		{"another method", "/v1/hook", "PUT", false, 0, 404},
		{"a method in lower case", "/v1/hook", "get", false, 0, 404},
		{"an upgrade", "/v1/hook", "GET", true, 0, 404},
		{"the route's refusal comes first", "/v1/other", "GET", false, -1, 404},
		{"undeclared length", "/v1/hook", "POST", false, -1, 411},
		{"over the largest", "/v1/hook", "POST", false, 11, 413},
	} {
		if code, _ := keyRoute(r, tc.path, tc.method, tc.upgrade, tc.length); code != tc.code {
			t.Errorf("%s: %d; want %d", tc.what, code, tc.code)
		}
	}
	if code, _ := keyRoute(nil, "/v1/hook", "GET", false, 0); code != 404 {
		t.Error("no route passes")
	}
	for _, tc := range []struct {
		h    http.Header
		want bool
	}{
		{http.Header{}, false},
		{http.Header{"Upgrade": {"websocket"}}, true},
		{http.Header{"Connection": {"keep-alive, Upgrade"}}, true},
		{http.Header{"Connection": {"keep-alive"}}, false},
	} {
		if asksUpgrade(tc.h) != tc.want {
			t.Errorf("%v: %v", tc.h, !tc.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-70] keys are managed by the
// one rule of links, over the names that take keys: a link name is no key
// name, a key name is no link name, and a name with both is both.
func TestMayManageWay(t *testing.T) {
	acct := grant.Account{Name: "svc", UID: 1001}
	g := &grant.Grant{Expires: 1 << 40, Entries: []grant.Entry{
		keyedEntry("k.example.test", grant.ModeKey, 8080, "", acct, "/x"),
		keyedEntry("lk.example.test", grant.ModeLinkKey, 8080, "", acct, "/x"),
		func() grant.Entry { e := static("l.example.test", grant.ModeLink, 8080); e.Account = &acct; return e }(),
	}}
	passwd := func() []byte { return []byte("svc:x:1001:1001::/:/bin/sh\n") }
	for _, tc := range []struct {
		name      string
		way       func(grant.Mode) bool
		caller    uint32
		want      linkVerdict
		wantEntry bool
	}{
		{"k.example.test", grant.Mode.HasKey, 1001, linkAllowed, true},
		{"lk.example.test", grant.Mode.HasKey, 1001, linkAllowed, true},
		{"lk.example.test", grant.Mode.HasLink, 1001, linkAllowed, true},
		{"l.example.test", grant.Mode.HasKey, 0, linkNotLinkName, false},
		{"l.example.test", grant.Mode.HasKey, 1001, linkNotAllowed, false},
		{"k.example.test", grant.Mode.HasLink, 0, linkNotLinkName, false},
		{"k.example.test", grant.Mode.HasKey, 1002, linkNotAllowed, true},
	} {
		v, e := mayManageWay(g, 0, mustName(t, tc.name), tc.caller, 900, passwd, true, tc.way)
		if v != tc.want || (e != nil) != tc.wantEntry {
			t.Errorf("%s by %d: %v, entry %v", tc.name, tc.caller, v, e != nil)
		}
	}
}
