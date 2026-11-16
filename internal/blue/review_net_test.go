package blue

import (
	"bytes"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Review from the position of a client on the internet (phase K, keys).
// Each test below failed on the code as reviewed: it states what the rules
// require.

// h2To is rawH2With for any name of the fixture.
func (f *fixture) h2To(t *testing.T, host string, settings ...http2.Setting) *h2Conn {
	t.Helper()
	tc, err := f.dialTLS(ctxWithin(t), host, "h2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	_ = tc.SetDeadline(time.Now().Add(within))
	if _, err := io.WriteString(tc, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	c := &h2Conn{t: t, tc: tc, fr: http2.NewFramer(tc, tc), dec: hpack.NewDecoder(4096, nil)}
	if err := c.fr.WriteSettings(settings...); err != nil {
		t.Fatal(err)
	}
	for {
		fr, err := c.fr.ReadFrame()
		if err != nil {
			t.Fatalf("no settings from the server: %v", err)
		}
		if sf, ok := fr.(*http2.SettingsFrame); ok && !sf.IsAck() {
			if err := c.fr.WriteSettingsAck(); err != nil {
				t.Fatal(err)
			}
			return c
		}
	}
}

// startKeysWith is startKeys with more configuration.
func startKeysWith(t *testing.T, more func(*Config)) *keyWorld {
	t.Helper()
	w := newKeyWorld(t)
	w.fixture = startFixture(t, fixtureOpts{config: func(c *Config) { w.config(c); more(c) }})
	w.sendGrant(w.entries(w.socks.me)...)
	w.waitServing(keySock, keyPort, linkKey)
	return w
}

// getRaw is get with the request-target sent exactly as target, which Go's
// client would otherwise escape ("{" as "%7B").
func getRaw(t *testing.T, c *http.Client, host, target string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+host+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.Opaque = target
	return do(t, c, req)
}

// waitHeads reads frames until the head of every stream in ids has come, in
// any order.
func (c *h2Conn) waitHeads(ids ...uint32) {
	c.t.Helper()
	want := map[uint32]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for len(want) > 0 {
		fr, err := c.fr.ReadFrame()
		if err != nil {
			c.t.Fatalf("%d heads still awaited: %v", len(want), err)
		}
		if hf, ok := fr.(*http2.HeadersFrame); ok {
			_, _ = c.dec.DecodeFull(hf.HeaderBlockFragment())
			delete(want, hf.StreamID)
		}
	}
}

// A client with no key could take every place of the machine's own limit
// (MaxRequests) and so shut out every holder of a live key, cheaply: an
// HTTP/2 connection whose window is zero, and requests on a key name that
// carry no key, each answered with blue's fixed 404 whose body cannot be
// sent. SPEC §6 (K-38) counts the per-name limit after the key "so that
// requests without a key take none of them", and says the machine's own
// limit stands above it. Here MaxRequests is 4.
//
// Proves SPEC §6 ("Proposed for phase K"): a request holds a place in the machine's limit only while it is forwarded; blue's own answers to requests without a key, stalled, hold none, and a live key on its route is served.
func TestKeylessAnswersHoldNoPortalPlace(t *testing.T) {
	w := startKeysWith(t, func(c *Config) { c.MaxRequests = 4 })
	k := w.newKey(t, keyPort, 0, "")
	c := w.h2To(t, keyPort, zeroWindow)
	for i := range 4 {
		c.request(uint32(1+2*i), [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", keyPort}, {":path", "/v1/{x}"}}, nil)
	}
	// Each stream's head arrives, in any order, and its 10-byte body cannot.
	c.waitHeads(1, 3, 5, 7)
	resp, body := getRaw(t, w.client(keyPort, true), keyPort, "/"+k.Key+portRoute)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a live key's request on its route while keyless requests stall: %d %q; want 200 (keyless requests must not hold the machine's places)", resp.StatusCode, body)
	}
}

// On a name with both ways in a holder of a key that has ended (expired,
// revoked, or another name's) could learn from blue's answer whether it is
// live without the service being contacted: outside the route, a live key
// got blue's fixed 404, a key that is not live the link rules' 401 page
// (with X-Portalgun-Answer and Connection: close). K-32: "Every refusal of
// a key's request is one fixed answer".
//
// Proves SPEC §6 ("Proposed for phase K"): on a name with both ways in, a live key outside its route is judged by the link rules exactly as a revoked key is: the same status, headers, body and connection.
func TestLinkKeyOutsideRouteIsNoKey(t *testing.T) {
	w := startKeys(t)
	live := w.newKey(t, linkKey, 0, "")
	gone := w.newKey(t, linkKey, 0, "")
	if _, err := w.blue.RevokeKey(w.socks.me, mustName(t, linkKey), gone.ID); err != nil {
		t.Fatal(err)
	}
	c := w.client(linkKey, true)
	r1, b1 := get(t, c, "https://"+linkKey+"/"+live.Key+"/not-the-route", nil)
	r2, b2 := get(t, c, "https://"+linkKey+"/"+gone.Key+"/not-the-route", nil)
	if r1.StatusCode != r2.StatusCode || b1 != b2 {
		t.Fatalf("live key outside its route: %d %q; revoked key: %d %q; the two must not be told apart", r1.StatusCode, b1, r2.StatusCode, b2)
	}
	// Every way out of the route, over HTTP/1.1 written out by hand: the
	// path, the method, an upgrade. The answers are the same, status, header
	// lines but Date, and body, and so is whether blue closes the connection
	// after them.
	before := w.portSvc.count()
	for _, c := range []struct{ what, method, req string }{
		{"path", "GET", "GET /%s/not-the-route HTTP/1.1\r\nHost: " + linkKey + "\r\n\r\n"},
		{"method", "PUT", "PUT /%s" + sockRoute + " HTTP/1.1\r\nHost: " + linkKey + "\r\nContent-Length: 0\r\n\r\n"},
		{"upgrade", "GET", "GET /%s" + sockRoute + " HTTP/1.1\r\nHost: " + linkKey + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"},
	} {
		type answer struct {
			status int
			header http.Header
			body   string
			close  bool
		}
		ask := func(k string) answer {
			resp, body := w.rawAnswer(t, linkKey, strings.Replace(c.req, "%s", k, 1), c.method)
			resp.Header.Del("Date")
			return answer{resp.StatusCode, resp.Header, body, resp.Close}
		}
		a1, a2 := ask(live.Key), ask(gone.Key)
		if !reflect.DeepEqual(a1, a2) {
			t.Errorf("%s: live key: %+v; revoked key: %+v", c.what, a1, a2)
		}
	}
	if w.portSvc.count() != before {
		t.Fatal("a request outside the route reached the service")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): on a name that takes keys alone, a live key outside its route still gets the one fixed 404, the same as a revoked key, and the service is not contacted.
func TestKeyNameOutsideRouteFixed404(t *testing.T) {
	w := startKeys(t)
	live := w.newKey(t, keySock, 0, "")
	gone := w.newKey(t, keySock, 0, "")
	if _, err := w.blue.RevokeKey(w.socks.me, mustName(t, keySock), gone.ID); err != nil {
		t.Fatal(err)
	}
	before := w.sockSvc.count()
	for _, k := range []string{live.Key, gone.Key} {
		resp, body := w.rawAnswer(t, keySock, "GET /"+k+"/not-the-route HTTP/1.1\r\nHost: "+keySock+"\r\n\r\n", "GET")
		wantKeyRefusal(t, "outside the route", resp, body)
	}
	if w.sockSvc.count() != before {
		t.Fatal("a request outside the route reached the service")
	}
}

// On a name with both ways in the service's answer to a request by key is
// served in the very origin of the browsers' sessions (K-31, one origin).
// Anyone holding a key of the name could have another site load or frame
// the key's route in a victim's browser. The request below is a cross-site
// one, from a frame, that the link rules (link.Judge) refuse with 403; the
// key does not make it a program's. It is judged by the link rules as a
// request with an ended key is, and gets the same answer, which no page may
// frame.
//
// Proves SPEC §6 ("Proposed for phase K"): on a name with both ways in, a request with a live key that carries a browser's cross-site marks is not a program's: the service is not contacted, and the answer is the link rules', byte for byte the one a revoked key gets, and cannot be framed.
func TestLinkKeyCrossSiteRequestNotAProgram(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, linkKey, 0, "")
	gone := w.newKey(t, linkKey, 0, "")
	if _, err := w.blue.RevokeKey(w.socks.me, mustName(t, linkKey), gone.ID); err != nil {
		t.Fatal(err)
	}
	h := http.Header{
		"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Dest": {"iframe"},
		"Origin": {"https://evil.example"}, "Cookie": {"svc=victim"},
	}
	before := w.portSvc.count()
	resp, body := send(t, w.client(linkKey, true), "POST", "https://"+linkKey+"/"+k.Key+sockRoute, "", h)
	if resp.StatusCode != http.StatusForbidden || w.portSvc.count() != before {
		t.Fatalf("the cross-site request by key: %d, the service contacted %d times", resp.StatusCode, w.portSvc.count()-before)
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Content-Security-Policy"), ","), "frame-ancestors 'none'") {
		t.Fatalf("blue's answer to a cross-site request by key on a link,key name may be framed: %v", resp.Header)
	}
	r2, b2 := send(t, w.client(linkKey, true), "POST", "https://"+linkKey+"/"+gone.Key+sockRoute, "", h)
	resp.Header.Del("Date")
	r2.Header.Del("Date")
	if r2.StatusCode != resp.StatusCode || b2 != body || !reflect.DeepEqual(r2.Header, resp.Header) {
		t.Fatalf("live key: %d %v %q; revoked key: %d %v %q", resp.StatusCode, resp.Header, body, r2.StatusCode, r2.Header, b2)
	}
}

// The headers by which common frameworks (Rails/Rack, Express
// method-override, Laravel/Symfony, ASP.NET) take another method, and those
// by which some take another path (X-Original-URL, X-Rewrite-URL), would let
// a key whose route is POST /v1/hook ask a service that honours them for
// DELETE, or for another path. K-35: "A narrow route forwards nothing but
// its one path, the methods it allows and its largest body"; K-36: "what is
// forwarded is exactly what was compared".
//
// Proves SPEC §6 ("Proposed for phase K"): a key's request reaches the service without the headers that ask for another method or another path.
func TestKeyRequestLosesOverrideHeaders(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, keySock, 0, "")
	over := overrideHeaders
	req, _ := http.NewRequest("POST", "https://"+keySock+"/"+k.Key+sockRoute, bytes.NewReader(nil))
	for _, h := range over {
		req.Header.Set(h, "DELETE")
	}
	if resp, _ := do(t, w.client(keySock, true), req); resp.StatusCode != http.StatusOK {
		t.Fatalf("the request: %d", resp.StatusCode)
	}
	got := w.sockSvc.last(t)
	for _, h := range over {
		if v := got.header.Get(h); v != "" {
			t.Errorf("the service received %s: %s with a key whose route allows GET and POST only", h, v)
		}
	}
}
