package blue

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// In these tests app.example.test is a link name, owned by svc (1001), and
// www.example.test an open name on the same service. Blue's own account is
// selfUID.
const (
	linkHost = "app.example.test"
	openHost = "www.example.test"
	selfUID  = 900
	ownerUID = 1001
)

// seenRequest is what the service received of one request.
type seenRequest struct {
	host, uri string
	header    http.Header
}

// linkService is a service that records every request it receives, echoes
// WebSocket messages at /ws, closes the connection without an answer at
// /drop, and does not answer /hang until the request ends.
type linkService struct {
	mu   sync.Mutex
	seen []seenRequest
}

func (s *linkService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.seen = append(s.seen, seenRequest{host: r.Host, uri: r.RequestURI, header: r.Header.Clone()})
	s.mu.Unlock()
	switch r.URL.Path {
	case "/ws":
		websocket.Handler(func(ws *websocket.Conn) { _, _ = io.Copy(ws, ws) }).ServeHTTP(w, r)
		return
	case "/drop":
		// No answer at all: the connection is closed.
		panic(http.ErrAbortHandler)
	case "/hang":
		// No answer until the request ends. The body is read first, so
		// that the server notices the connection closing.
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
		return
	}
	_, _ = io.WriteString(w, "from the service")
}

func (s *linkService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}

func (s *linkService) last(t *testing.T) seenRequest {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.seen) == 0 {
		t.Fatal("the service received nothing")
	}
	return s.seen[len(s.seen)-1]
}

// linkWorld is a blue portal serving linkHost as a link name and openHost
// as an open one, from one service.
type linkWorld struct {
	*fixture
	svc      *linkService
	accounts atomic.Pointer[string]
}

func startLinks(t *testing.T, more func(*fixtureOpts)) *linkWorld {
	t.Helper()
	w := &linkWorld{svc: &linkService{}}
	p := passwdSample
	w.accounts.Store(&p)
	srv := httptest.NewServer(w.svc)
	t.Cleanup(srv.Close)
	port := servicePort(t, srv)
	o := fixtureOpts{config: func(c *Config) {
		c.UID = func() uint32 { return selfUID }
		c.AccountFile = func() ([]byte, error) { return []byte(*w.accounts.Load()), nil }
		c.ReportSoon = 10 * time.Millisecond
		// The service runs in this test's account; the grant gives it to svc.
		c.Sockets = ownedPorts(map[int]uint32{port: ownerUID})
	}}
	if more != nil {
		more(&o)
	}
	w.fixture = startFixture(t, o)
	e := static(linkHost, grant.ModeLink, port)
	e.Account = &grant.Account{Name: "svc", UID: ownerUID}
	w.sendGrant(e, static(openHost, grant.ModeOpen, port))
	w.waitServing(linkHost, openHost)
	return w
}

// newLink makes a link as blue's own account and returns it and its token.
func (w *linkWorld) newLink(t *testing.T) (LinkMade, string) {
	t.Helper()
	m, err := w.blue.NewLink(selfUID, mustName(t, linkHost), link.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	prefix := "https://" + linkHost + link.Path + "?t="
	if !strings.HasPrefix(m.URL, prefix) || len(m.URL) != len(prefix)+link.SecretLen {
		t.Fatalf("link of the wrong form (%d bytes)", len(m.URL))
	}
	return m, strings.TrimPrefix(m.URL, prefix)
}

// browser is a client for host that does not follow redirects.
func (w *linkWorld) browser(host string, h2 bool) *http.Client {
	c := w.client(host, h2)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func send(t *testing.T, c *http.Client, method, target, body string, header http.Header) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	// A method other than GET and HEAD carries what a browser sends with a
	// form posted from the name's own page, unless header says otherwise.
	if _, given := header["Sec-Fetch-Site"]; method != "GET" && method != "HEAD" && !given {
		for k, v := range browserPost() {
			req.Header[k] = v
		}
	}
	for k, v := range header {
		req.Header[k] = v
	}
	return do(t, c, req)
}

// wantOwn checks the headers every answer of blue's own on a link name
// carries, and those of its pages if page is set.
func wantOwn(t *testing.T, h http.Header, page bool) {
	t.Helper()
	want := map[string]string{
		"Cache-Control":          "no-store",
		"Referrer-Policy":        "no-referrer",
		"X-Content-Type-Options": "nosniff",
	}
	if page {
		want["Content-Type"] = "text/html; charset=utf-8"
		want["Content-Security-Policy"] = pagePolicy
	}
	for k, v := range want {
		if got := h.Values(k); len(got) != 1 || got[0] != v {
			t.Errorf("%s: %q; want %q", k, got, v)
		}
	}
	if !page && h.Get("Content-Security-Policy") != "" {
		t.Errorf("a plain answer carries a content policy")
	}
}

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)

// The exact pages of SPEC §6 and the brief, written out in full.
const (
	wantUnusable  = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>This link cannot be used</title></head><body><h1>This link cannot be used</h1><p>It may have expired or been used already. Ask whoever sent it for a new one.</p></body></html>`
	wantNoSession = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>A link is needed</title></head><body><h1>A link is needed</h1><p>This page opens only by a link. Ask whoever runs it for one.</p></body></html>`
	wantTryLater  = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Try again later</title></head><body><h1>Try again later</h1><p>This link is good, but it cannot be used just now. Try again in a few minutes.</p></body></html>`
	wantSignedOut = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Signed out</title></head><body><h1>Signed out</h1><p>This browser no longer has access. A new link is needed to come back.</p></body></html>`
)

func wantConfirmation(token string) string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Continue to app.example.test</title></head><body><h1>app.example.test</h1><p>This link lets this browser into app.example.test.</p><form method="post" action="/.portalgun/link"><input type="hidden" name="t" value="` + token + `"><button type="submit">Continue</button></form></body></html>`
}

// wantReplacing is the confirmation page for a browser that already has a
// session of the name.
func wantReplacing(token string) string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Continue to app.example.test</title></head><body><h1>app.example.test</h1><p>This link lets this browser into app.example.test.</p><p>This browser already has access by another link. Continuing replaces it.</p><form method="post" action="/.portalgun/link"><input type="hidden" name="t" value="` + token + `"><button type="submit">Continue</button></form></body></html>`
}

// Proves SPEC §6: a link's whole exchange on a link name, over both
// protocols: opening shows the confirmation page and uses nothing,
// confirming counts the use and sets the cookie, the cookie lets requests
// through with blue's three headers, and nothing gets through without it.
func TestLinkExchange(t *testing.T) {
	for _, proto := range protocols {
		t.Run(proto.name, func(t *testing.T) {
			w := startLinks(t, nil)
			c := w.browser(linkHost, proto.h2)
			made, token := w.newLink(t)

			// Proves SPEC §6: opening a link shows the confirmation page, as often as it is opened, and uses nothing.
			for range 2 {
				resp, body := send(t, c, "GET", made.URL, "", nil)
				if resp.StatusCode != http.StatusOK || body != wantConfirmation(token) {
					t.Fatalf("GET link: %d %q", resp.StatusCode, body)
				}
				wantOwn(t, resp.Header, true)
				// Proves SPEC §6: nothing under /.portalgun/ carries X-Portalgun-Answer.
				if resp.Header.Get(headerAnswer) != "" {
					t.Fatal("the confirmation page carries X-Portalgun-Answer")
				}
			}
			// Proves SPEC §6: HEAD of a link answers as GET does, without the page.
			resp, body := send(t, c, "HEAD", made.URL, "", nil)
			if resp.StatusCode != http.StatusOK || body != "" {
				t.Fatalf("HEAD link: %d %q", resp.StatusCode, body)
			}
			wantOwn(t, resp.Header, true)
			if w.svc.count() != 0 {
				t.Fatal("the service saw the exchange")
			}

			// Proves SPEC §6: confirming answers 303 to / with the session cookie, host-only, Secure, HttpOnly, SameSite=Lax.
			resp, _ = send(t, c, "POST", "https://"+linkHost+link.Path, "t="+token, nil)
			if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
				t.Fatalf("POST: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
			}
			wantOwn(t, resp.Header, false)
			sc := resp.Header.Values("Set-Cookie")
			if len(sc) != 1 {
				t.Fatalf("%d Set-Cookie lines", len(sc))
			}
			value, attrs, _ := strings.Cut(sc[0], "; ")
			cookie, ok := strings.CutPrefix(value, link.CookieName+"=")
			if !ok || len(cookie) != link.SecretLen {
				t.Fatal("the cookie is not the session cookie with a 43-character value")
			}
			if attrs != "Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Lax" {
				t.Fatalf("cookie attributes %q", attrs)
			}
			if resp.Header.Get(headerAnswer) != "" {
				t.Fatal("the confirmation's answer carries X-Portalgun-Answer")
			}

			// Proves SPEC §6: a request with the session reaches the service with blue's three headers, and none the client forged.
			forged := http.Header{
				"X-Portalgun-Link":    {"forged-link"},
				"X-Portalgun_Payload": {"forged-payload"},
				"X-Portalgun-Session": {"forged-session"},
				"X-Portalgun_Link":    {"forged-link-2"},
				"Cookie":              {link.CookieName + "=" + cookie + "; other=1"},
			}
			resp, body = send(t, c, "GET", "https://"+linkHost+"/page?q=1", "", forged)
			if resp.StatusCode != http.StatusOK || body != "from the service" {
				t.Fatalf("with the session: %d %q", resp.StatusCode, body)
			}
			got := w.svc.last(t)
			if got.uri != "/page?q=1" {
				t.Fatalf("the service saw %q", got.uri)
			}
			if v := got.header.Values(headerLink); len(v) != 1 || v[0] != made.ID {
				t.Fatalf("X-Portalgun-Link %q; want the link's identifier", v)
			}
			if v, ok := got.header[headerPayload]; !ok || len(v) != 1 || v[0] != "" {
				t.Fatalf("X-Portalgun-Payload %q; want one, empty", v)
			}
			if v := got.header.Values(headerSession); len(v) != 1 || !hex32.MatchString(v[0]) || v[0] == made.ID {
				t.Fatalf("X-Portalgun-Session %q", v)
			}
			for k, v := range got.header {
				if strings.Contains(strings.Join(v, ","), "forged") {
					t.Fatalf("the service saw the forged %s", k)
				}
			}
			// The second request of the session carries the same session.
			session := got.header.Get(headerSession)
			send(t, c, "GET", "https://"+linkHost+"/", "", http.Header{"Cookie": {link.CookieName + "=" + cookie}})
			if w.svc.last(t).header.Get(headerSession) != session {
				t.Fatal("a session's requests carry different session identifiers")
			}

			// Proves SPEC §6: without a session blue answers 401 with X-Portalgun-Answer: session-required, and the service sees nothing.
			before := w.svc.count()
			for _, h := range []http.Header{
				nil,
				{"Cookie": {link.CookieName + "=" + strings.Repeat("A", link.SecretLen)}},
				// Proves SPEC §6: a request with two session cookies has no session.
				{"Cookie": {link.CookieName + "=" + cookie + "; " + link.CookieName + "=" + cookie}},
			} {
				resp, body = send(t, c, "GET", "https://"+linkHost+"/", "", h)
				if resp.StatusCode != http.StatusUnauthorized || body != wantNoSession {
					t.Fatalf("without a session: %d %q", resp.StatusCode, body)
				}
				if resp.Header.Get(headerAnswer) != "session-required" {
					t.Fatal("the 401 lacks X-Portalgun-Answer")
				}
				wantOwn(t, resp.Header, true)
			}
			if w.svc.count() != before {
				t.Fatal("the service was contacted without a session")
			}

			// Proves SPEC §6: a link of one use cannot be confirmed twice, nor opened after.
			for _, m := range []string{"POST", "GET"} {
				b := ""
				target := made.URL
				if m == "POST" {
					b, target = "t="+token, "https://"+linkHost+link.Path
				}
				resp, body = send(t, c, m, target, b, nil)
				if resp.StatusCode != http.StatusForbidden || body != wantUnusable {
					t.Fatalf("%s of a spent link: %d %q", m, resp.StatusCode, body)
				}
				wantOwn(t, resp.Header, true)
			}

			// Proves AGENTS.md rule 2: blue's log holds no token, no cookie value and no query of the link.
			for _, l := range w.log.all() {
				if strings.Contains(l, token) || strings.Contains(l, cookie) || strings.Contains(l, "t=") || strings.Contains(l, "forged") {
					t.Fatalf("log line repeats a secret or the request: %s", l)
				}
			}
			if !logged(w.log, "link made", "link="+made.ID) || !logged(w.log, "session made", "link="+made.ID, "session="+session) {
				t.Fatal("the link made and the session made are not logged by their identifiers")
			}
			if !logged(w.log, "request answered by blue", "status=403", "reason=spent") {
				t.Fatal("the spent link's reason is not logged")
			}
		})
	}
}

// logged reports whether some log line holds msg and every one of parts.
func logged(r *recorder, msg string, parts ...string) bool {
	for _, l := range r.all() {
		if !strings.Contains(l, " "+msg) {
			continue
		}
		all := true
		for _, p := range parts {
			all = all && strings.Contains(l, p)
		}
		if all {
			return true
		}
	}
	return false
}

// Proves SPEC §6: on a link name every path under /.portalgun/ is blue's
// own and never reaches the service; a link that is not a token, in any of
// its forms, gets the one page for a link that cannot be used.
func TestLinkOwnPaths(t *testing.T) {
	w := startLinks(t, nil)
	c := w.browser(linkHost, false)
	_, token := w.newLink(t)
	base := "https://" + linkHost
	for _, tc := range []struct {
		name, method, target, body string
		status                     int
	}{
		// Proves SPEC §6: another path under /.portalgun/ is answered 404 by blue.
		{"other path", "GET", base + "/.portalgun/other", "", 404},
		// Proves SPEC §6: /.portalgun/ itself is blue's.
		{"prefix", "GET", base + "/.portalgun/", "", 404},
		// Proves SPEC §6: the path is judged decoded: an escaped dot is still blue's.
		{"escaped", "GET", base + "/%2Eportalgun/other", "", 404},
		// Proves SPEC §6: a path under /.portalgun/link is not the link.
		{"below link", "GET", base + "/.portalgun/link/x?t=" + token, "", 404},
		// Proves SPEC §6: a method other than GET, HEAD and POST on the link is answered 405.
		{"put", "PUT", base + link.Path + "?t=" + token, "t=" + token, 405},
		// Proves SPEC §6: a link with no query cannot be used.
		{"no query", "GET", base + link.Path, "", 403},
		// Proves SPEC §6: a token one character short cannot be used.
		{"short", "GET", base + link.Path + "?t=" + token[1:], "", 403},
		// Proves SPEC §6: a second t cannot be used.
		{"second t", "GET", base + link.Path + "?t=" + token + "&t=" + token, "", 403},
		// Proves SPEC §6: another parameter before t cannot be used.
		{"parameter first", "GET", base + link.Path + "?x=1&t=" + token, "", 403},
		// Proves SPEC §6: an escaped character in the token cannot be used.
		{"escape", "GET", base + link.Path + "?t=" + token[:42] + "%41", "", 403},
		// Proves SPEC §6: a token of the right form that blue never issued cannot be used.
		{"unknown", "GET", base + link.Path + "?t=" + strings.Repeat("A", link.SecretLen), "", 403},
		// Proves SPEC §6: a confirmation with no body cannot be used.
		{"post empty", "POST", base + link.Path, "", 403},
		// Proves SPEC §6: a confirmation whose body has more than the token cannot be used.
		{"post extra", "POST", base + link.Path, "t=" + token + "&x=1", 403},
		// Proves SPEC §6: a confirmation of more than 64 bytes is not read beyond them.
		{"post large", "POST", base + link.Path, "t=" + token + strings.Repeat("A", 100), 403},
		// Proves SPEC §6: a confirmation with the token in the query and not the body cannot be used.
		{"post query", "POST", base + link.Path + "?t=" + token, "x", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := send(t, c, tc.method, tc.target, tc.body, nil)
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d; want %d", resp.StatusCode, tc.status)
			}
			wantOwn(t, resp.Header, tc.status == 403)
			if tc.status == 403 && body != wantUnusable {
				t.Fatalf("page %q", body)
			}
			if tc.status == 405 && resp.Header.Get("Allow") != "GET, HEAD, POST" {
				t.Fatalf("Allow %q", resp.Header.Get("Allow"))
			}
			if resp.Header.Get(headerAnswer) != "" {
				t.Fatal("an answer under /.portalgun/ carries X-Portalgun-Answer")
			}
		})
	}
	// Proves SPEC §6: a path that a service would clean into /.portalgun/ is blue's too.
	rc := w.raw(t)
	rc.write("GET /a/../.portalgun/x HTTP/1.1\r\nHost: " + linkHost + "\r\n\r\n")
	if resp, _ := rc.response("GET"); resp.StatusCode != 404 {
		t.Fatalf("a dotted path: %d", resp.StatusCode)
	}
	if w.svc.count() != 0 {
		t.Fatal("the service saw a request under /.portalgun/")
	}
	// None of it used the link.
	w.showPage(t, linkHost, token)
	resp, _ := send(t, c, "POST", base+link.Path, "t="+token, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the link was used by the refused requests: %d", resp.StatusCode)
	}
}

func TestIsOwnPath(t *testing.T) {
	for _, c := range []struct {
		p    string
		want bool
	}{
		// Proves SPEC §6: the link's path is blue's.
		{"/.portalgun/link", true},
		// Proves SPEC §6: every path under /.portalgun/ is blue's.
		{"/.portalgun/logout", true},
		// Proves SPEC §6: /.portalgun/ itself is blue's.
		{"/.portalgun/", true},
		// Proves SPEC §6: a path that cleans to one under /.portalgun/ is blue's.
		{"/a/../.portalgun/x", true},
		// Proves SPEC §6: a doubled slash before /.portalgun/ is blue's.
		{"//.portalgun/x", true},
		// Proves SPEC §6: /.portalgun without its slash cleans to blue's prefix and is blue's.
		{"/.portalgun", true},
		// Proves SPEC §6: an ordinary path is the service's.
		{"/", false},
		// Proves SPEC §6: a name that only begins like blue's is the service's.
		{"/.portalgunx/link", false},
		// Proves SPEC §6: blue's prefix further down a path is the service's.
		{"/app/.portalgun/link", false},
	} {
		if got := isOwnPath(c.p); got != c.want {
			t.Errorf("isOwnPath(%q) = %v; want %v", c.p, got, c.want)
		}
	}
}

// Proves SPEC §6: an open name's traffic is untouched: /.portalgun/ goes to
// its service like any path, and it gets no X-Portalgun-* header, forged or
// blue's, and no header of blue's own answers.
func TestOpenNameUntouched(t *testing.T) {
	w := startLinks(t, nil)
	_, token := w.newLink(t)
	c := w.browser(openHost, false)
	forged := http.Header{"X-Portalgun-Link": {"forged"}, "X-Portalgun_Session": {"forged"}}
	for _, target := range []string{link.Path + "?t=" + token, "/.portalgun/other", "/"} {
		resp, body := send(t, c, "GET", "https://"+openHost+target, "", forged)
		if resp.StatusCode != http.StatusOK || body != "from the service" {
			t.Fatalf("%s: %d %q", target, resp.StatusCode, body)
		}
		if resp.Header.Get("Cache-Control") != "" || resp.Header.Get(headerAnswer) != "" {
			t.Fatalf("%s: blue added its own headers to an open name's answer", target)
		}
		got := w.svc.last(t)
		if got.uri != target || got.host != openHost {
			t.Fatalf("the service saw %q on %q", got.uri, got.host)
		}
		for k := range got.header {
			if removedRequestHeader(k) && !strings.HasPrefix(strings.ToLower(k), "x-forwarded-") {
				t.Fatalf("the service saw %s on an open name", k)
			}
		}
	}
	// Proves SPEC §6: on an open name nothing is judged, a cookie of blue's name passes to the service as it came, and no content policy is added.
	sent := link.CookieName + "=" + strings.Repeat("A", link.SecretLen) + "; other=1"
	resp, body := send(t, c, "POST", "https://"+openHost+"/form", "a=1", http.Header{
		"Sec-Fetch-Site": {"cross-site"}, "Sec-Fetch-Mode": {"cors"}, "Origin": {"https://b.example.test"}, "Cookie": {sent},
	})
	if resp.StatusCode != http.StatusOK || body != "from the service" {
		t.Fatalf("a request from another site on the open name: %d %q", resp.StatusCode, body)
	}
	if v := w.svc.last(t).header.Values("Cookie"); len(v) != 1 || v[0] != sent {
		t.Fatalf("the open name's service received the cookies %q", v)
	}
	if v := resp.Header.Values("Content-Security-Policy"); len(v) != 0 {
		t.Fatalf("a content policy was added to an open name's answer: %q", v)
	}
	// The open name's traffic used nothing of the link name's.
	w.showPage(t, linkHost, token)
	resp, _ = send(t, w.browser(linkHost, false), "POST", "https://"+linkHost+link.Path, "t="+token, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirm: %d", resp.StatusCode)
	}
}

// Proves SPEC §6: a WebSocket on a link name needs a session as any
// request does, and carries blue's headers to the service.
func TestLinkWebSocket(t *testing.T) {
	w := startLinks(t, nil)
	c := w.browser(linkHost, false)
	_, token := w.newLink(t)
	w.showPage(t, linkHost, token)
	resp, _ := send(t, c, "POST", "https://"+linkHost+link.Path, "t="+token, nil)
	cookie := resp.Cookies()[0].Value

	open := func(withCookie bool) (*websocket.Conn, error) {
		tc, err := w.dialTLS(ctxWithin(t), linkHost)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tc.Close() })
		cfg, err := websocket.NewConfig("wss://"+linkHost+"/ws", "https://"+linkHost)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Header = http.Header{"X-Portalgun-Session": {"forged"}}
		if withCookie {
			cfg.Header.Set("Cookie", link.CookieName+"="+cookie)
		}
		return websocket.NewClient(cfg, tc)
	}
	ws, err := open(true)
	if err != nil {
		t.Fatalf("upgrade with the session: %v", err)
	}
	wsEchoes(t, ws)
	got := w.svc.last(t)
	if got.uri != "/ws" || !hex32.MatchString(got.header.Get(headerSession)) || got.header.Get(headerLink) == "" {
		t.Fatalf("the WebSocket's request reached the service without blue's headers")
	}
	before := w.svc.count()
	if _, err := open(false); err == nil {
		t.Fatal("upgrade without a session succeeded")
	}
	if w.svc.count() != before {
		t.Fatal("the service saw an upgrade without a session")
	}
}

// Proves SPEC §11: on a link name blue closes the connection after
// answering a request that had no session: over HTTP/1.1 at once, and over
// HTTP/2 by GOAWAY, after which the connection ends.
func TestLinkNoSessionClosesConnection(t *testing.T) {
	w := startLinks(t, nil)
	rc := w.raw(t)
	rc.write("GET / HTTP/1.1\r\nHost: " + linkHost + "\r\n\r\n")
	resp, body := rc.response("GET")
	if resp.StatusCode != 401 || body != wantNoSession || !resp.Close {
		t.Fatalf("HTTP/1.1: %d, close %v", resp.StatusCode, resp.Close)
	}
	rc.closed()

	// Every frame is read here, to the connection's end, so that a GOAWAY
	// sent before the answer's own frames is seen too.
	h2 := w.rawH2(t)
	h2.request(1, [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", linkHost}, {":path", "/"}}, nil)
	status, body, goaway, ended := "", "", false, false
	for {
		fr, err := h2.fr.ReadFrame()
		if err != nil {
			ended = !isTimeout(err)
			break
		}
		switch fr := fr.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				_ = h2.fr.WriteSettingsAck()
			}
		case *http2.HeadersFrame:
			fields, err := h2.dec.DecodeFull(fr.HeaderBlockFragment())
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range fields {
				switch f.Name {
				case ":status":
					status = f.Value
				case "connection":
					t.Fatal("HTTP/2: a Connection header was sent")
				}
			}
		case *http2.DataFrame:
			body += string(fr.Data())
		case *http2.GoAwayFrame:
			goaway = true
			if fr.ErrCode != http2.ErrCodeNo || fr.LastStreamID != 1 {
				t.Fatalf("GOAWAY %v, last stream %d", fr.ErrCode, fr.LastStreamID)
			}
		}
	}
	if status != "401" || body != wantNoSession {
		t.Fatalf("HTTP/2: %q %q", status, body)
	}
	if !goaway || !ended {
		t.Fatalf("HTTP/2: GOAWAY %v, connection ended %v", goaway, ended)
	}
}

// Proves SPEC §6: who may make a link, through blue itself: the name's
// account, root and blue's own account; a bystander, and the owner's number
// once the account file gives it to another name, are told only that they
// may not; root learns when a name is not a link name.
func TestNewLinkWho(t *testing.T) {
	w := startLinks(t, nil)
	app, www := mustName(t, linkHost), mustName(t, openHost)
	for _, c := range []struct {
		caller uint32
		n      names.Name
		want   error
	}{
		// Proves SPEC §6: the name's account may make its links.
		{ownerUID, app, nil},
		// Proves SPEC §6: root may make links for a link name.
		{0, app, nil},
		// Proves SPEC §6: blue's own account may make links for a link name.
		{selfUID, app, nil},
		// Proves SPEC §6: a bystander may not, and is told only that.
		{1002, app, ErrLinkNotAllowed},
		// Proves SPEC §6: a bystander asking about an open name is told only that it may not.
		{1002, www, ErrLinkNotAllowed},
		// Proves SPEC §6: root asking about an open name is told it is not a link name in force.
		{0, www, ErrNotLinkName},
		// Proves SPEC §6: blue's own account asking about an unknown name is told it is not a link name in force.
		{selfUID, mustName(t, "nope.example.test"), ErrNotLinkName},
		// Proves SPEC §6: an owner asking about an unknown name is told only that it may not.
		{ownerUID, mustName(t, "nope.example.test"), ErrLinkNotAllowed},
	} {
		if _, err := w.blue.NewLink(c.caller, c.n, link.DefaultOptions()); !errors.Is(err, c.want) {
			t.Errorf("caller %d, %s: %v; want %v", c.caller, c.n, err, c.want)
		}
	}
	moved := "root:x:0:0::/:/bin/sh\nnewcomer:x:1001:1001::/:/bin/sh\n"
	w.accounts.Store(&moved)
	if _, err := w.blue.NewLink(ownerUID, app, link.DefaultOptions()); !errors.Is(err, ErrLinkNotAllowed) {
		t.Fatalf("owner's number given to another: %v", err)
	}
	if !logged(w.log, "link refused", "name="+linkHost, "account=svc", "uid=1001") {
		t.Fatal("the refusal of an account whose number moved is not logged")
	}
}

// Proves SPEC §6 (Proposed, "when blue cannot save its state"): a link that
// cannot be saved is not made, and a confirmation that cannot be saved
// counts no use, makes no session, and is told to try later (503).
func TestLinkNotSaved(t *testing.T) {
	var failing atomic.Bool
	w := startLinks(t, func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == linksFile && failing.Load() {
					return errors.New("disk full")
				}
				return orig(name, data)
			}
		}
	})
	app := mustName(t, linkHost)
	failing.Store(true)
	if _, err := w.blue.NewLink(selfUID, app, link.DefaultOptions()); !errors.Is(err, ErrLinkNotSaved) {
		t.Fatalf("NewLink with a failing write: %v", err)
	}
	failing.Store(false)
	made, token := w.newLink(t)
	w.showPage(t, linkHost, token)
	c := w.browser(linkHost, false)
	failing.Store(true)
	resp, body := send(t, c, "POST", "https://"+linkHost+link.Path, "t="+token, nil)
	if resp.StatusCode != http.StatusServiceUnavailable || body != wantTryLater || len(resp.Cookies()) != 0 {
		t.Fatalf("confirm with a failing write: %d", resp.StatusCode)
	}
	wantOwn(t, resp.Header, true)
	if !logged(w.log, "link not confirmed", "reason=could not be saved") {
		t.Fatal("the true reason is not logged")
	}
	failing.Store(false)
	// The use was not counted: the one use is still there.
	if resp, _ := send(t, c, "GET", made.URL, "", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("after a failed confirmation the link is not usable: %d", resp.StatusCode)
	}
	if resp, _ := send(t, c, "POST", "https://"+linkHost+link.Path, "t="+token, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirm: %d", resp.StatusCode)
	}
}

// failingReader is a source of random bytes that has none.
type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

// Proves SPEC §6: without random bytes no link is made.
func TestLinkNoRandom(t *testing.T) {
	w := startLinks(t, func(o *fixtureOpts) {
		prev := o.config
		o.config = func(c *Config) { prev(c); c.Rand = failingReader{} }
	})
	if _, err := w.blue.NewLink(selfUID, mustName(t, linkHost), link.DefaultOptions()); !errors.Is(err, ErrLinkNotSaved) {
		t.Fatalf("NewLink without random bytes: %v", err)
	}
	if !logged(w.log, "link not made", "reason=no random bytes") {
		t.Fatal("the true reason is not logged")
	}
}

// Proves SPEC §6 (Proposed, item 6): expiry reads blue's time: a session
// ends after its lifetime, and a link after its own.
func TestLinkExpiry(t *testing.T) {
	w := startLinks(t, nil)
	c := w.browser(linkHost, false)
	_, token := w.newLink(t)
	unused, _ := w.newLink(t)
	w.showPage(t, linkHost, token)
	resp, _ := send(t, c, "POST", "https://"+linkHost+link.Path, "t="+token, nil)
	cookie := http.Header{"Cookie": {link.CookieName + "=" + resp.Cookies()[0].Value}}
	if resp, _ := send(t, c, "GET", "https://"+linkHost+"/", "", cookie); resp.StatusCode != 200 {
		t.Fatalf("with the session: %d", resp.StatusCode)
	}
	// Idle for two hours: the session has ended.
	w.clock.Advance(link.DefaultIdle)
	if resp, _ := send(t, c, "GET", "https://"+linkHost+"/", "", cookie); resp.StatusCode != 401 {
		t.Fatalf("after the idle timeout: %d", resp.StatusCode)
	}
	w.clock.Advance(link.DefaultTTL)
	if resp, _ := send(t, c, "GET", unused.URL, "", nil); resp.StatusCode != 403 {
		t.Fatalf("an expired link: %d", resp.StatusCode)
	}
}

// Proves SPEC §6 ("Before phase B is built", item 6): expiry reads the later
// of blue's clock and its time floor, so a wall clock set back below the
// floor gives no link, and no session, more life: not a link's lifetime, a
// session's lifetime or its idle timeout.
func TestLinkExpiryClockSetBack(t *testing.T) {
	w := startLinks(t, nil)
	app := mustName(t, linkHost)
	start := w.clock.Now()
	short := link.Options{TTL: time.Hour, Uses: 3, Session: 30 * time.Minute, Idle: 30 * time.Minute}
	_, tok := w.makeLink(t, linkHost, short)
	lived := w.confirm(t, linkHost, tok) // its lifetime ends first
	idle := link.Options{TTL: time.Hour, Uses: 1, Session: 3 * time.Hour, Idle: 20 * time.Minute}
	_, itok := w.makeLink(t, linkHost, idle)
	idler := w.confirm(t, linkHost, itok) // its idle timeout ends first

	// Idle for 25 minutes, then the clock goes back to the start.
	w.clock.Advance(25 * time.Minute)
	w.clock.SetWall(start)
	if now := w.blue.impl.timeNow(); now.Before(start.Add(25*time.Minute - time.Second)) {
		t.Fatalf("blue's time %v went back with the clock", now.Sub(start))
	}
	if _, sess := w.linkLives(t, app, itok, idler); sess {
		t.Fatal("a session idle past its timeout lives with the clock set back")
	}
	if _, sess := w.linkLives(t, app, tok, lived); !sess {
		t.Fatal("a session within its lifetime has ended")
	}
	// 35 minutes on by the floor: the session's lifetime is over.
	w.clock.Advance(10 * time.Minute)
	w.clock.SetWall(start)
	if _, sess := w.linkLives(t, app, tok, lived); sess {
		t.Fatal("a session past its lifetime lives with the clock set back")
	}
	if st := w.statusWith(t, linkHost, "/", lived); st != http.StatusUnauthorized {
		t.Fatalf("the ended session: %d", st)
	}
	// 65 minutes on: the link's own lifetime is over.
	w.clock.Advance(30 * time.Minute)
	w.clock.SetWall(start)
	if l, _ := w.linkLives(t, app, tok, lived); l {
		t.Fatal("a link past its lifetime is usable with the clock set back")
	}
	if st := w.statusWith(t, linkHost, link.Path+"?t="+tok); st != http.StatusForbidden {
		t.Fatalf("the expired link: %d", st)
	}
}

// Proves SPEC §10: blue's report counts the live links and sessions of each
// link name it serves, and no open name.
func TestLinkReportCounts(t *testing.T) {
	w := startLinks(t, nil)
	_, token := w.newLink(t)
	w.waitReport("one link, no session", func(r *grant.Report) bool {
		return len(r.Links) == 1 && r.Links[0] == grant.LinkCount{Name: linkHost, Links: 1, Sessions: 0}
	})
	w.showPage(t, linkHost, token)
	send(t, w.browser(linkHost, false), "POST", "https://"+linkHost+link.Path, "t="+token, nil)
	w.waitReport("the link spent, one session", func(r *grant.Report) bool {
		return len(r.Links) == 1 && r.Links[0] == grant.LinkCount{Name: linkHost, Links: 0, Sessions: 1}
	})
}

// Proves SPEC §6 and §7: links and sessions outlive a restart of blue, and
// the links file, like the state directory, is closed to every account but
// blue's own; it holds no token and no cookie.
func TestLinksSurviveRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	svc := &linkService{}
	srv := httptest.NewServer(svc)
	t.Cleanup(srv.Close)
	cfg := func(o *fixtureOpts) {
		o.config = func(c *Config) { c.UID = func() uint32 { return selfUID } }
	}
	port := servicePort(t, srv)
	e := static(linkHost, grant.ModeLink, port)
	f := s.start(c, cfg)
	f.sendGrant(e)
	f.waitServing(linkHost)
	made, err := f.blue.NewLink(selfUID, mustName(t, linkHost), link.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	token := made.URL[len(made.URL)-link.SecretLen:]
	for _, p := range []string{s.dir.Path(), filepath.Join(s.dir.Path(), linksFile)} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is open to others: %v", filepath.Base(p), info.Mode())
		}
	}
	saved, err := os.ReadFile(filepath.Join(s.dir.Path(), linksFile))
	if err != nil || bytes.Contains(saved, []byte(token)) || !bytes.Contains(saved, []byte(made.ID)) {
		t.Fatal("the links file holds the token, or not the link")
	}
	f.stop()

	g := s.start(c, cfg)
	g.serial = f.serial
	testutil.Eventually(t, within, "the stored grant served again", func() bool { return g.servingIs(linkHost) })
	// What blue remembers of the pages it served is gone with the restart:
	// the page is shown again first.
	g.showPage(t, linkHost, token)
	resp, _ := send(t, (&linkWorld{fixture: g}).browser(linkHost, false), "POST", "https://"+linkHost+link.Path, "t="+token, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("a link made before the restart: %d", resp.StatusCode)
	}
}

// Proves SPEC §6: a links file that does not decode is logged, blue starts
// with no links, and the file is left alone until a change is saved.
func TestLinksFileNotValid(t *testing.T) {
	s := newSameRed(t)
	if err := s.dir.Write(linksFile, []byte("not a store")); err != nil {
		t.Fatal(err)
	}
	f := s.start(testutil.NewClock(time.Now()), func(o *fixtureOpts) {
		o.config = func(c *Config) { c.UID = func() uint32 { return selfUID } }
	})
	if f.log.count("the links file is not valid; starting with no links") != 1 {
		t.Fatal("the file that does not decode is not logged")
	}
	if b, _ := os.ReadFile(filepath.Join(s.dir.Path(), linksFile)); string(b) != "not a store" {
		t.Fatal("the file was changed before any link was made")
	}
	f.sendGrant(static(linkHost, grant.ModeLink, 8080))
	f.waitServing(linkHost)
	if _, err := f.blue.NewLink(selfUID, mustName(t, linkHost), link.DefaultOptions()); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(s.dir.Path(), linksFile))
	if _, err := link.Decode(b); err != nil {
		t.Fatal("the file was not replaced by the first change")
	}
}
