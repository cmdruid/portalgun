package blue

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// Review from the position of a client on the internet (phase K, keys;
// re-based on bearer keys in phase O). Each test below failed on the code as
// reviewed: it states what the rules require.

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
	w.sendGrant(w.entries()...)
	w.waitServing(keySock, keyOpen, keyPort, linkKey, openRouted)
	return w
}

// getRaw is get with the request-target sent exactly as target, which Go's
// client would otherwise escape ("{" as "%7B"), and the header lines of h.
func getRaw(t *testing.T, c *http.Client, host, target string, h http.Header) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+host+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.URL.Opaque = target
	req.Header = h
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
// (MaxRequests) and so shut out every holder of a valid key, cheaply: an
// HTTP/2 connection whose window is zero, and requests on a restricted
// portal that carry no credential, each answered by blue itself (here its
// 404 under /.portalgun/, which keeps the connection open, as the 401 does
// not) with a body that cannot be sent. SPEC §6 (K-38) counts the per-name limit after the key
// "so that requests without a key take none of them", and says the
// machine's own limit stands above it. Here MaxRequests is 4.
//
// Proves SPEC §6 ("Proposed for phase O"): a request holds a place in the machine's limit only while it is forwarded; blue's own answers to requests without a credential, stalled, hold none, and a valid key's request on the route is served.
func TestKeylessAnswersHoldNoPortalPlace(t *testing.T) {
	w := startKeysWith(t, func(c *Config) { c.MaxRequests = 4 })
	k := w.newKey(t, keyPort, 0)
	c := w.h2To(t, keyPort, zeroWindow)
	for i := range 4 {
		c.request(uint32(1+2*i), [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", keyPort}, {":path", "/.portalgun/x"}}, nil)
	}
	// Each stream's head arrives, in any order, and its body cannot.
	c.waitHeads(1, 3, 5, 7)
	resp, body := getRaw(t, w.client(keyPort, true), keyPort, portRoute, bearerHeader(k.Key))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("a valid key's request on its route while requests without a credential stall: %d %q; want 200 (they must not hold the machine's places)", resp.StatusCode, body)
	}
}

// The headers by which common frameworks (Rails/Rack, Express
// method-override, Laravel/Symfony, ASP.NET) take another method, and those
// by which some take another path (X-Original-URL, X-Rewrite-URL), would let
// a client whose route is POST /v1/hook ask a service that honours them for
// DELETE, or for another path. K-35: "A narrow route forwards nothing but
// its one path, the methods it allows and its largest body"; K-36: "what is
// forwarded is exactly what was compared". The route keeps both (O-10).
//
// Proves SPEC §6 ("Proposed for phase O"): a request on a route reaches the service without the headers that ask for another method or another path.
func TestKeyRequestLosesOverrideHeaders(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, keyPort, 0)
	req, _ := http.NewRequest("POST", "https://"+keyPort+"/", bytes.NewReader(nil))
	req.URL.Opaque = portRoute
	req.Header = bearerHeader(k.Key)
	for _, h := range overrideHeaders {
		req.Header.Set(h, "DELETE")
	}
	if resp, _ := do(t, w.client(keyPort, true), req); resp.StatusCode != http.StatusOK {
		t.Fatalf("the request: %d", resp.StatusCode)
	}
	got := w.portSvc.last(t)
	for _, h := range overrideHeaders {
		if v := got.header.Get(h); v != "" {
			t.Errorf("the service received %s: %s on a route that allows GET and POST only", h, v)
		}
	}
}
