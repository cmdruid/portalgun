package blue

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
)

// In these tests k.example.test is a key name whose destination is the
// socket "svc" in a directory the test made (testSockets), owned by this
// test's account ("pblue", not blue's own); kp.example.test a key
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

// keyWorld is a blue serving the three names above.
type keyWorld struct {
	*fixture
	socks            *testSockets
	sockSvc, portSvc *linkService
	port             int
	// morePorts are other ports whose services are svc's, set before blue
	// is started.
	morePorts []int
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
		keyedEntry(keySock, grant.ModeKey, 0, w.socks.path("svc"), grant.Account{Name: "pblue", UID: sockOwner}, sockRoute),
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
	w.socks.config(c)
	c.ReportSoon = 10 * time.Millisecond
}

// newKey makes a key for host, as the admin does, and lists it in a new
// grant.
func (w *keyWorld) newKey(t *testing.T, host string, ttl time.Duration, payload string) keyMade {
	t.Helper()
	m := w.makeKey(t, host, ttl, payload)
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
	w.dropKey(keySock, revoked.ID)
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

// Proves SPEC §6 ("Proposed for phase N"): the grant's account of a socket
// portal no longer has to own the socket: with the entry's account another
// than the socket file's owner, a request with a live key is served, since
// the rule of the socket's path alone decides; no alarm is raised.
func TestKeySocketOwnerNotJudged(t *testing.T) {
	w := startKeys(t)
	w.sendGrant(w.entries(65000)...)
	w.waitAccepted()
	m := w.newKey(t, keySock, 0, "")
	resp, _ := w.rawAnswer(t, keySock, request("GET", keySock, "/"+m.Key+sockRoute, ""), "GET")
	if resp.StatusCode != http.StatusOK || w.sockSvc.count() != 1 {
		t.Fatalf("another account's entry: %d, %d requests", resp.StatusCode, w.sockSvc.count())
	}
	for _, l := range w.log.all() {
		if strings.Contains(l, "alarm raised") || strings.Contains(l, "socket refused") {
			t.Fatalf("%q", l)
		}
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
	m, token := w.makeLink(t, linkKey, link.DefaultOptions())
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
