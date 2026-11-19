package blue

import (
	"bufio"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §5: a request's ordinary headers, Authorization and cookies
// among them, reach the service unchanged, and blue adds exactly
// X-Forwarded-For and X-Forwarded-Proto.
func TestPassThroughRequestHeaders(t *testing.T) {
	seen := make(chan http.Header, 1)
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
	}))
	sent := http.Header{
		"Authorization":   {"Bearer abc.def"},
		"Cookie":          {"session=one; theme=dark"},
		"X-Custom":        {"first", "second"},
		"Accept":          {"text/html"},
		"Accept-Encoding": {"identity"},
		"Accept-Language": {"en"},
		"User-Agent":      {"test-browser/1"},
		"Referer":         {"https://app.example.test/"},
		"Origin":          {"https://app.example.test"},
		"Cache-Control":   {"no-cache"},
		"If-None-Match":   {`"v1"`},
		// Near misses of the removed names pass.
		"X-Forwardedfor":    {"near miss"},
		"Xportalgun-Thing":  {"near miss"},
		"X-Portalgun":       {"near miss"},
		"Forwarded-For":     {"near miss"},
		"X-Real-Ip-Not":     {"near miss"},
		"X-Portalgunthings": {"near miss"},
	}
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			resp, _ := get(t, f.client("app.example.test", p.h2), "https://app.example.test/p?q=1", sent)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			got := <-seen
			want := sent.Clone()
			// What blue adds, and nothing else. HTTP itself requires nothing
			// more of a GET without a body: the host is not a header here.
			want.Set("X-Forwarded-For", browserAddr.Addr().String())
			want.Set("X-Forwarded-Proto", "https")
			// And what asks the service to close the connection after its
			// answer: no connection to a service carries two requests.
			want.Set("Connection", "close")
			if !sameHeader(got, want) {
				t.Fatalf("service saw\n%v\nwant\n%v", got, want)
			}
		})
	}
}

// sameHeader compares two headers name by name and value by value.
func sameHeader(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if !slices.Equal(v, b[k]) {
			return false
		}
	}
	return true
}

// Proves SPEC §5: an answer's status, headers, several Set-Cookie and body
// reach the browser unchanged, with nothing added but what HTTP's framing
// and Date need.
func TestPassThroughAnswer(t *testing.T) {
	answer := http.Header{
		"Set-Cookie":      {"a=1; Path=/; Secure", "b=2; HttpOnly"},
		"X-Service-Thing": {"kept"},
		"Content-Type":    {"application/json"},
		"Cache-Control":   {"private"},
	}
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range answer {
			w.Header()[k] = v
		}
		w.WriteHeader(203)
		io.WriteString(w, `{"ok":true}`)
	}))
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			resp, body := get(t, f.client("app.example.test", p.h2), "https://app.example.test/", nil)
			if resp.StatusCode != 203 || body != `{"ok":true}` {
				t.Fatalf("status %d body %q", resp.StatusCode, body)
			}
			got := resp.Header.Clone()
			// The service's own server sets these two; they pass as well.
			for _, k := range []string{"Date", "Content-Length"} {
				if got.Get(k) == "" {
					t.Fatalf("no %s", k)
				}
				delete(got, k)
			}
			if !sameHeader(got, answer) {
				t.Fatalf("browser saw\n%v\nwant\n%v", got, answer)
			}
		})
	}
}

// Proves SPEC §11: blue adds nothing to an answer: no Via, no Server, and no
// content type guessed for an answer the service sent without one.
func TestNothingAddedToAnswer(t *testing.T) {
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The service's own server would guess one too.
		w.Header()["Content-Type"] = nil
		io.WriteString(w, "<html><body>no type given</body></html>")
	}))
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			resp, body := get(t, f.client("app.example.test", p.h2), "https://app.example.test/", nil)
			if resp.StatusCode != 200 || !strings.HasPrefix(body, "<html>") {
				t.Fatalf("status %d body %q", resp.StatusCode, body)
			}
			for _, k := range []string{"Content-Type", "Via", "Server", "X-Content-Type-Options"} {
				if v, ok := resp.Header[k]; ok {
					t.Fatalf("%s: %q added", k, v)
				}
			}
		})
	}
}

// Proves SPEC §5: a response streams as the service writes it: the first
// piece reaches the browser before the last is written.
func TestStreamsInPieces(t *testing.T) {
	release := make(chan struct{})
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first;")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, "second")
	}))
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			resp, err := f.client("app.example.test", p.h2).Get("https://app.example.test/stream")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			first := make([]byte, len("first;"))
			if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "first;" {
				t.Fatalf("first piece %q, %v", first, err)
			}
			release <- struct{}{}
			rest, err := io.ReadAll(resp.Body)
			if err != nil || string(rest) != "second" {
				t.Fatalf("rest %q, %v", rest, err)
			}
		})
	}
}

// Proves SPEC §11: a 300 kB POST reaches the service whole and its echo
// comes back whole; the body limit refuses nothing that arrives at speed.
func TestLargePostEchoed(t *testing.T) {
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The whole body first: Go's HTTP/1 server, the service's, stops
		// reading a body once the handler begins its answer, unless told
		// otherwise, and then closes the connection under blue's writes.
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		w.Write(b)
	}))
	payload := strings.Repeat("0123456789abcdef", 300<<10/16)
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", "https://app.example.test/upload", strings.NewReader(payload))
			resp, body := do(t, f.client("app.example.test", p.h2), req)
			if resp.StatusCode != 200 || body != payload {
				t.Fatalf("status %d, %d bytes back of %d", resp.StatusCode, len(body), len(payload))
			}
		})
	}
}

// Proves SPEC §11: a service may take its time to begin its answer, within
// the wait allowed.
func TestDelayedAnswer(t *testing.T) {
	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, "late")
	}))
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			type result struct {
				code int
				body string
			}
			done := make(chan result, 1)
			go func() {
				resp, err := f.client("app.example.test", p.h2).Get("https://app.example.test/")
				if err != nil {
					done <- result{}
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				done <- result{resp.StatusCode, string(b)}
			}()
			<-arrived
			release <- struct{}{}
			if r := <-done; r.code != 200 || r.body != "late" {
				t.Fatalf("status %d body %q", r.code, r.body)
			}
		})
	}
}

// Proves SPEC §11: every removed header, in several spellings, is gone at
// the service, and X-Forwarded-For holds only blue's value.
func TestForgedHeadersRemoved(t *testing.T) {
	seen := make(chan http.Header, 1)
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
	}))
	forged := http.Header{
		"Forwarded":           {"for=6.6.6.6"},
		"X-Forwarded-For":     {"6.6.6.6"},
		"X-Forwarded-Host":    {"evil.example.test"},
		"X-Forwarded-Proto":   {"http"},
		"X-Forwarded-Port":    {"80"},
		"X-Real-Ip":           {"6.6.6.6"},
		"X_real_ip":           {"6.6.6.6"},
		"X_Forwarded_For":     {"6.6.6.6"},
		"x-forwarded_host":    {"evil.example.test"},
		"X-PORTALGUN-PAYLOAD": {"forged"},
		"X-Portalgun_Session": {"forged"},
		"X_PORTALGUN_LINK":    {"forged"},
		"X-Portalgun-Answer":  {"forged"},
		"X-Keep":              {"kept"},
	}
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			resp, _ := get(t, f.client("app.example.test", p.h2), "https://app.example.test/", forged)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			got := <-seen
			want := http.Header{
				"X-Keep":            {"kept"},
				"X-Forwarded-For":   {"192.0.2.7"},
				"X-Forwarded-Proto": {"https"},
				"Accept-Encoding":   {"gzip"},  // Go's client adds it
				"Connection":        {"close"}, // blue's, for the service
				"User-Agent":        {"Go-http-client/" + map[bool]string{false: "1.1", true: "2.0"}[p.h2]},
			}
			if !sameHeader(got, want) {
				t.Fatalf("service saw\n%v\nwant\n%v", got, want)
			}
		})
	}
}

// Proves SPEC §10: a client cannot have one of blue's headers removed, or its
// own forwarding headers kept, by naming them in Connection.
func TestConnectionCannotUndoBlue(t *testing.T) {
	seen := make(chan http.Header, 1)
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
	}))
	c := f.raw(t)
	c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\n" +
		"X-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Proto: http\r\nX-Portalgun-Payload: forged\r\n" +
		"Connection: X-Forwarded-For, X-Forwarded-Proto, X-Portalgun-Payload\r\n\r\n")
	if resp, _ := c.response("GET"); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	got := <-seen
	want := http.Header{"X-Forwarded-For": {"192.0.2.7"}, "X-Forwarded-Proto": {"https"}, "Connection": {"close"}}
	if !sameHeader(got, want) {
		t.Fatalf("service saw %v; want %v", got, want)
	}
}

// Proves SPEC §11: X-Forwarded-For is the address red gave for the stream,
// IPv6 in its canonical form, an IPv4 address mapped into IPv6 as IPv4.
func TestForwardedForFromRed(t *testing.T) {
	seen := make(chan string, 1)
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- strings.Join(r.Header["X-Forwarded-For"], "|")
	}))
	for from, want := range map[string]string{
		"[2001:db8::5]:443":     "2001:db8::5",
		"[::ffff:192.0.2.9]:80": "192.0.2.9",
	} {
		tc, err := f.dialFrom(ctxWithin(t), netip.MustParseAddrPort(from))
		if err != nil {
			t.Fatal(err)
		}
		c := &rawConn{t: t, tc: tc}
		c.br = bufio.NewReader(tc)
		c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
		c.response("GET")
		tc.Close()
		if got := <-seen; got != want {
			t.Fatalf("from %s: X-Forwarded-For %q; want %q", from, got, want)
		}
	}
}

// Proves SPEC §5: over HTTP/2 the host forwarded is the authority blue
// checked; a separate, disagreeing host field is discarded, and the service
// receives one host.
func TestHTTP2HostField(t *testing.T) {
	type seenReq struct {
		host  string
		hosts []string
	}
	seen := make(chan seenReq, 1)
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- seenReq{r.Host, r.Header["Host"]}
	}))
	c := f.rawH2(t)
	base := func(authority string) [][2]string {
		out := [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}}
		if authority != "" {
			out = append(out, [2]string{":authority", authority})
		}
		return out
	}
	// Authority checked, host field disagreeing.
	c.request(1, append(base("app.example.test"), [2]string{"host", "www.example.test"}), nil)
	if a := c.answer(1); a.status != "200" {
		t.Fatalf("status %q", a.status)
	}
	if s := <-seen; s.host != "app.example.test" || len(s.hosts) != 0 {
		t.Fatalf("service saw host %q and host fields %q", s.host, s.hosts)
	}
	// The authority decides the request rule, whatever the host field says.
	c.request(3, append(base("www.example.test"), [2]string{"host", "app.example.test"}), nil)
	if a := c.answer(3); a.status != "421" || a.body != bodyMisdirected {
		t.Fatalf("status %q body %q; want 421", a.status, a.body)
	}
	// Without an authority, Go's server takes the host field as the
	// authority; it is checked and forwarded as the one host.
	c.request(5, append(base(""), [2]string{"host", "app.example.test"}), nil)
	if a := c.answer(5); a.status != "200" {
		t.Fatalf("status %q", a.status)
	}
	if s := <-seen; s.host != "app.example.test" || len(s.hosts) != 0 {
		t.Fatalf("service saw host %q and host fields %q", s.host, s.hosts)
	}
}

// Proves SPEC §10: a WebSocket upgrade passes, and the browser and the
// service then talk directly.
func TestWebSocketEcho(t *testing.T) {
	f, _ := startData(t, nil, websocket.Handler(func(ws *websocket.Conn) { io.Copy(ws, ws) }))
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	cfg, err := websocket.NewConfig("wss://app.example.test/ws", "https://app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	ws, err := websocket.NewClient(cfg, tc)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	for _, msg := range []string{"hello", "second frame", strings.Repeat("x", 70000)} {
		if err := websocket.Message.Send(ws, msg); err != nil {
			t.Fatal(err)
		}
		// The echo may come back in several frames.
		b := make([]byte, len(msg))
		if _, err := io.ReadFull(ws, b); err != nil {
			t.Fatal(err)
		}
		if back := string(b); back != msg {
			t.Fatalf("echo of %d bytes came back as %d", len(msg), len(back))
		}
	}
}

// Proves SPEC §10: every upgrade that is not a WebSocket's is refused with
// blue's 400, and the service sees nothing.
func TestRefusedUpgrades(t *testing.T) {
	var hits counter
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.add() }))
	cases := []struct{ name, request string }{
		{"h2c", "GET / HTTP/1.1\r\nHost: app.example.test\r\nUpgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n"},
		{"websocket and more", "GET / HTTP/1.1\r\nHost: app.example.test\r\nUpgrade: websocket, foo\r\nConnection: Upgrade\r\n\r\n"},
		{"post", "POST / HTTP/1.1\r\nHost: app.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n"},
		{"no connection", "GET / HTTP/1.1\r\nHost: app.example.test\r\nUpgrade: websocket\r\n\r\n"},
		{"http/1.0", "GET / HTTP/1.0\r\nHost: app.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := f.raw(t)
			c.write(tc.request)
			method := strings.Fields(tc.request)[0]
			resp, body := c.response(method)
			if resp.StatusCode != 400 || body != bodyBadRequest {
				t.Fatalf("status %d body %q; want blue's 400", resp.StatusCode, body)
			}
		})
	}
	// Over HTTP/2 an Upgrade field makes the request malformed; Go's server
	// answers 400 itself, before blue's handler.
	t.Run("HTTP/2", func(t *testing.T) {
		c := f.rawH2(t)
		c.request(1, [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "app.example.test"}, {"upgrade", "websocket"}}, nil)
		if a := c.answer(1); a.status != "400" {
			t.Fatalf("status %q reset %v; want 400", a.status, a.reset)
		}
	})
	if n := hits.get(); n != 0 {
		t.Fatalf("the service saw %d refused upgrades", n)
	}
}

// Proves SPEC §11: HTTP/2 offers no extended CONNECT, and a request that
// uses it anyway is refused before it reaches the service.
func TestNoExtendedConnect(t *testing.T) {
	var hits counter
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.add() }))
	c := f.rawH2(t)
	for _, s := range c.settings {
		if s.ID == http2.SettingEnableConnectProtocol && s.Val != 0 {
			t.Fatalf("blue offers extended CONNECT")
		}
	}
	c.request(1, [][2]string{{":method", "CONNECT"}, {":protocol", "websocket"}, {":scheme", "https"}, {":path", "/"}, {":authority", "app.example.test"}}, nil)
	if a := c.answer(1); a.status == "200" || a.status == "101" {
		t.Fatalf("extended CONNECT answered %q", a.status)
	}
	if n := hits.get(); n != 0 {
		t.Fatalf("the service saw %d requests", n)
	}
}

// Proves SPEC §11: CONNECT is refused with blue's 405, over HTTP/1.1 and
// HTTP/2, and the service sees nothing.
func TestConnectRefused(t *testing.T) {
	var hits counter
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.add() }))
	c := f.raw(t)
	c.write("CONNECT app.example.test:443 HTTP/1.1\r\nHost: app.example.test:443\r\n\r\n")
	if resp, body := c.response("CONNECT"); resp.StatusCode != 405 || body != bodyNotAllowed {
		t.Fatalf("HTTP/1.1: status %d body %q", resp.StatusCode, body)
	}
	h := f.rawH2(t)
	h.request(1, [][2]string{{":method", "CONNECT"}, {":authority", "app.example.test:443"}}, nil)
	if a := h.answer(1); a.status != "405" || a.body != bodyNotAllowed {
		t.Fatalf("HTTP/2: status %q body %q", a.status, a.body)
	}
	if n := hits.get(); n != 0 {
		t.Fatalf("the service saw %d requests", n)
	}
}

// hijacking answers with a 101 of its own making, then writes a secret down
// the connection and holds it open until its request ends.
func hijacking(status string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString(status + "secret from the service")
		brw.Flush()
		io.Copy(io.Discard, conn)
	})
}

// Proves SPEC §10: a service that switches protocols when it was not asked
// to, or to another protocol than WebSocket, gets no tunnel to the browser.
func TestHostileServiceSwitch(t *testing.T) {
	cases := []struct {
		name, answer string
		websocket    bool
	}{
		{"101 websocket to a plain request", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", false},
		{"101 without upgrade to a plain request", "HTTP/1.1 101 Switching Protocols\r\n\r\n", false},
		{"101 h2c to a websocket upgrade", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := startData(t, nil, hijacking(tc.answer))
			c := f.raw(t)
			req := "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n"
			if tc.websocket {
				req = "GET / HTTP/1.1\r\nHost: app.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
			}
			c.write(req)
			resp, body := c.response("GET")
			if resp.StatusCode != 502 || body != bodyBadGateway {
				t.Fatalf("status %d body %q; want blue's 502", resp.StatusCode, body)
			}
			// Nothing of the service's switched connection follows.
			c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n")
			rest, _ := io.ReadAll(c.br)
			if strings.Contains(string(rest), "secret") {
				t.Fatalf("the service's switched connection reached the browser: %q", rest)
			}
		})
	}
	t.Run("HTTP/2", func(t *testing.T) {
		f, _ := startData(t, nil, hijacking("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		resp, body := get(t, f.client("app.example.test", true), "https://app.example.test/", nil)
		if resp.StatusCode != 502 || body != bodyBadGateway {
			t.Fatalf("status %d body %q", resp.StatusCode, body)
		}
	})
}

// Proves SPEC §11: when the service has not begun to answer in time blue
// answers 504 with a fixed body.
func TestServiceWait(t *testing.T) {
	f, _ := startData(t, func(c *Config) { c.ServiceWait = 200 * time.Millisecond }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			resp, body := get(t, f.client("app.example.test", p.h2), "https://app.example.test/", nil)
			if resp.StatusCode != 504 || body != bodyGatewayTimeout {
				t.Fatalf("status %d body %q; want 504", resp.StatusCode, body)
			}
		})
	}
	// The second answer, within a second of the first, is left out of the
	// log and counted (logAnswer's gate).
	if l := f.answeredByBlue(); len(l) != 1 || !strings.Contains(l[0], ruleServiceWait) {
		t.Fatalf("log %q", l)
	}
}

// Proves SPEC §11: when the service cannot be reached blue answers 502 with
// a fixed body, and says so in its log.
func TestServiceUnreachable(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	f.sendGrant(static("app.example.test", grant.AccessOpen, deadPort(t)))
	f.waitServing("app.example.test")
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			resp, body := get(t, f.client("app.example.test", p.h2), "https://app.example.test/", nil)
			if resp.StatusCode != 502 || body != bodyBadGateway {
				t.Fatalf("status %d body %q", resp.StatusCode, body)
			}
		})
	}
	if l := f.answeredByBlue(); len(l) != 1 || !strings.Contains(l[0], ruleUnreachable) || !strings.Contains(l[0], "name=app.example.test") {
		t.Fatalf("log %q", l)
	}
}

// Proves SPEC §11: Expect: 100-continue works through blue and its body rule.
func TestExpectContinue(t *testing.T) {
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The whole body first: Go's HTTP/1 server, the service's, discards
		// a small body's unread rest once the handler begins its answer.
		b, _ := io.ReadAll(r.Body)
		w.Write(b)
	}))
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			c := f.client("app.example.test", p.h2)
			c.Transport.(*http.Transport).ExpectContinueTimeout = within
			req, _ := http.NewRequest("PUT", "https://app.example.test/", strings.NewReader(strings.Repeat("e", 5000)))
			req.Header.Set("Expect", "100-continue")
			resp, body := do(t, c, req)
			if resp.StatusCode != 200 || len(body) != 5000 {
				t.Fatalf("status %d, %d bytes", resp.StatusCode, len(body))
			}
		})
	}
}

// Proves SPEC §5: blue passes the query as it came, even one Go's proxy
// would re-encode.
func TestQueryUnchanged(t *testing.T) {
	seen := make(chan string, 1)
	f, _ := startData(t, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.RequestURI
	}))
	var once sync.Once
	for _, uri := range []string{"/a?x=1;y=2", "/b?%zz=1", "/c/%2F/d?q=a+b&q=%20"} {
		c := f.raw(t)
		c.write("GET " + uri + " HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
		resp, _ := c.response("GET")
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d", uri, resp.StatusCode)
		}
		if got := <-seen; got != uri {
			once.Do(func() { t.Errorf("service saw %q; want %q", got, uri) })
		}
	}
}

// waitLog waits until blue has logged n of its own answers.
func waitLog(t *testing.T, f *fixture, n int) []string {
	t.Helper()
	testutil.Eventually(t, within, "blue's answers logged", func() bool { return len(f.answeredByBlue()) >= n })
	return f.answeredByBlue()
}
