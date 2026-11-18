package blue

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
)

// wantRefused is the page of a request that the rule on requests other
// pages cause refuses, written out in full.
const wantRefused = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Refused</title></head><body><h1>Refused</h1><p>This request came from another site, and this page does not take those.</p></body></html>`

const sibling = "https://b.example.test"

// raw1 is an HTTP/1.1 request written out with exactly the header lines
// given ("Name: value"), and body if not empty.
func raw1(method, host, path, body string, lines ...string) string {
	s := method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n"
	for _, l := range lines {
		s += l + "\r\n"
	}
	if body != "" {
		s += "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	return s + "\r\n" + body
}

// upgradeLines are the lines of a WebSocket's opening request.
func upgradeLines() []string {
	return []string{"Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="}
}

// cookieLine is the Cookie line of a session cookie's value.
func cookieLine(v string) string { return "Cookie: " + link.CookieName + "=" + v }

// sendRaw writes req on a new HTTP/1.1 connection to host and reads the
// answer.
func (f *fixture) sendRaw(t *testing.T, host, method, req string) (*http.Response, string) {
	t.Helper()
	rc := f.rawTo(t, host)
	rc.write(req)
	return rc.response(method)
}

// wantOtherPage checks the 403 of the rule on requests other pages cause:
// exact status, blue's headers and page, and X-Portalgun-Answer: refused on
// an address that is the service's, none on one of blue's own.
func wantOtherPage(t *testing.T, resp *http.Response, body string, ownPath bool) {
	t.Helper()
	if resp.StatusCode != http.StatusForbidden || body != wantRefused {
		t.Fatalf("refusal: %d %q", resp.StatusCode, body)
	}
	wantOwn(t, resp.Header, true)
	want := []string{"refused"}
	if ownPath {
		want = nil
	}
	if got := resp.Header.Values(headerAnswer); !slices.Equal(got, want) {
		t.Fatalf("X-Portalgun-Answer %q; want %q", got, want)
	}
	if len(resp.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("a refusal sets a cookie")
	}
}

// Proves SPEC §6: on a link name the rule on requests that other pages
// cause refuses each of its three kinds before anything else, on an address
// of the service's (403, X-Portalgun-Answer: refused) and on blue's own
// /.portalgun/link and /.portalgun/logout (403, no X-Portalgun-Answer); the
// service never sees a refused request, and the log names the rule by its
// fixed words and nothing the request sent.
func TestOtherPagesRefused(t *testing.T) {
	w := startLinks(t, nil)
	_, token := w.newLink(t)
	cookie := w.confirm(t, linkHost, token)
	kinds := []struct {
		name, method, body string
		lines              []string
		reason             link.Refused
	}{
		// Proves SPEC §6: a fetch that the browser marks as from a sibling is refused.
		{"other origin", "GET", "", []string{"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty", "Origin: " + sibling}, link.OtherOrigin},
		// Proves SPEC §6: a form posted from a sibling is refused.
		{"other origin post", "POST", "t=" + token, []string{"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document", "Origin: " + sibling}, link.OtherOrigin},
		// Proves SPEC §6: an upgrade whose Origin is a sibling's is refused.
		{"upgrade origin", "GET", "", append(upgradeLines(), "Origin: "+sibling), link.UpgradeOrigin},
		// Proves SPEC §6: a state-changing request without Sec-Fetch-Site and without the name's Origin is refused.
		{"change origin", "POST", "t=" + token, nil, link.ChangeOrigin},
	}
	paths := []struct {
		path string
		own  bool
	}{
		// Proves SPEC §6: an address of the service's carries X-Portalgun-Answer: refused.
		{"/page", false},
		// Proves SPEC §6 ("Before phase B is built", item 7): nothing under /.portalgun/ carries X-Portalgun-Answer, a refusal included.
		{link.Path, true},
		// Proves SPEC §6 ("Before phase B is built", item 7): nothing under /.portalgun/ carries X-Portalgun-Answer, a refusal included.
		{logoutPath, true},
	}
	for _, p := range paths {
		for _, k := range kinds {
			t.Run(p.path+" "+k.name, func(t *testing.T) {
				before := w.svc.count()
				lines := append(slices.Clone(k.lines), cookieLine(cookie))
				resp, body := w.sendRaw(t, linkHost, k.method, raw1(k.method, linkHost, p.path, k.body, lines...))
				wantOtherPage(t, resp, body, p.own)
				if w.svc.count() != before {
					t.Fatal("the service saw a refused request")
				}
				if !logged(w.log, "request answered by blue", "status=403", "rule="+ruleOtherPage, "reason="+k.reason.String()) {
					t.Fatalf("the refusal is not logged by its rule: %q", w.log.all())
				}
			})
		}
	}
	// None of it ended the session or used anything.
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
		t.Fatalf("the session after the refusals: %d", s)
	}
	for _, l := range w.log.all() {
		if strings.Contains(l, sibling) || strings.Contains(l, cookie) || strings.Contains(l, "same-site") {
			t.Fatalf("a log line repeats what the request sent: %s", l)
		}
	}
}

// Proves SPEC §6: what a browser does on the name's own pages, and a link
// followed from elsewhere, pass the rule; what a sibling's page makes the
// visitor's browser do does not, and changes nothing.
func TestOtherPagesExchange(t *testing.T) {
	w := startLinks(t, nil)
	made, token := w.newLink(t)

	// Proves SPEC §6: a confirmation posted from a sibling (Sec-Fetch-Site: same-site, its Origin) is refused and counts no use.
	resp, body := w.sendRaw(t, linkHost, "POST", raw1("POST", linkHost, link.Path, "t="+token,
		"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document", "Origin: "+sibling))
	wantOtherPage(t, resp, body, true)
	// Proves SPEC §6: the confirmation as a browser sends it (Sec-Fetch-Site: same-origin, Origin: null) succeeds; the link's one use was still there.
	w.showPage(t, linkHost, token)
	resp, _ = w.sendRaw(t, linkHost, "POST", raw1("POST", linkHost, link.Path, "t="+token,
		"Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document", "Sec-Fetch-User: ?1", "Origin: null"))
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("the confirmation as a browser sends it: %d", resp.StatusCode)
	}
	cookie := sessionCookie(t, resp)
	if !logged(w.log, "session made", "link="+made.ID) {
		t.Fatal("no session made")
	}

	// Proves SPEC §6: signing out posted from a sibling is refused, and the session lives.
	resp, body = w.sendRaw(t, linkHost, "POST", raw1("POST", linkHost, logoutPath, "",
		"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document", "Origin: "+sibling, cookieLine(cookie)))
	wantOtherPage(t, resp, body, true)
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
		t.Fatalf("the session after a sibling's sign-out: %d", s)
	}

	// Proves SPEC §6: a WebSocket opened from a sibling's page with the visitor's session is refused, and the service never sees it.
	for _, origin := range []string{sibling, "https://" + linkHost + ":443"} {
		before := w.svc.count()
		lines := append(upgradeLines(), "Origin: "+origin, cookieLine(cookie))
		resp, body = w.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/ws", "", lines...))
		// Proves SPEC §6: an Origin carrying a port is not the name's own.
		wantOtherPage(t, resp, body, false)
		if w.svc.count() != before {
			t.Fatalf("the service saw an upgrade from %q", origin)
		}
	}
	// Proves SPEC §6: an Origin carrying a port is not the name's own on a state-changing request without Sec-Fetch-Site either.
	resp, body = w.sendRaw(t, linkHost, "POST", raw1("POST", linkHost, "/form", "a=1", "Origin: https://"+linkHost+":443", cookieLine(cookie)))
	wantOtherPage(t, resp, body, false)

	// Proves SPEC §6: a link followed from another site (a GET navigation) reaches the service with the session.
	before := w.svc.count()
	resp, body = w.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/followed", "",
		"Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document", cookieLine(cookie)))
	if resp.StatusCode != http.StatusOK || body != "from the service" || w.svc.count() != before+1 || w.svc.last(t).uri != "/followed" {
		t.Fatalf("a followed link: %d %q", resp.StatusCode, body)
	}
	// Proves SPEC §6: the name's own WebSocket (its own Origin) passes.
	w.openWSWith(t, linkHost, cookie)
}

// Proves SPEC §6: on an open name nothing is judged: a request a sibling's
// page caused reaches its service.
func TestOtherPagesOpenName(t *testing.T) {
	w := startLinks(t, nil)
	before := w.svc.count()
	resp, body := w.sendRaw(t, openHost, "POST", raw1("POST", openHost, "/form", "a=1",
		"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty", "Origin: "+sibling))
	if resp.StatusCode != http.StatusOK || body != "from the service" || w.svc.count() != before+1 {
		t.Fatalf("an open name's request from a sibling: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get(headerAnswer) != "" {
		t.Fatal("an open name's answer carries X-Portalgun-Answer")
	}
}

// Proves SPEC §13 ("every answer blue gives by itself, with its header"):
// every answer blue gives by itself on a link name carries
// Cache-Control: no-store, and X-Portalgun-Answer exactly when it is given
// in the service's place: session-required on the 401, refused on a 403
// of the rule on an address of the service's, and on nothing else.
func TestBlueAnswersOnALinkName(t *testing.T) {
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
		prev := o.config
		o.config = func(c *Config) {
			prev(c)
			slowBodyConfig(c)
			c.ServiceWait = testWindow
		}
	})
	_, token := w.newLink(t)
	_, spare := w.newLink(t)
	cookie := w.confirm(t, linkHost, token)
	post := func(path, body string, more ...string) string {
		return raw1("POST", linkHost, path, body, append(more, "Sec-Fetch-Site: same-origin", "Origin: null")...)
	}
	for _, c := range []struct {
		name, method, req string
		status            int
		answer            string // "" for none
		before            func()
		after             func()
	}{
		// Proves SPEC §13: the confirmation page carries no X-Portalgun-Answer and Cache-Control: no-store.
		{name: "confirmation page", method: "GET", req: raw1("GET", linkHost, link.Path+"?t="+spare, ""), status: 200},
		// Proves SPEC §13: the page of a link that cannot be used carries no X-Portalgun-Answer.
		{name: "unusable", method: "GET", req: raw1("GET", linkHost, link.Path+"?t="+token, ""), status: 403},
		// Proves SPEC §13: the try-later page carries no X-Portalgun-Answer.
		{name: "try later", method: "POST", req: post(link.Path, "t="+spare), status: 503,
			before: func() { failing.Store(true) }, after: func() { failing.Store(false) }},
		// Proves SPEC §13: the 303 of a confirmation carries no X-Portalgun-Answer.
		{name: "confirmed", method: "POST", req: post(link.Path, "t="+spare), status: 303},
		// Proves SPEC §13: the 404 under /.portalgun/ carries no X-Portalgun-Answer.
		{name: "not found", method: "GET", req: raw1("GET", linkHost, "/.portalgun/other", ""), status: 404},
		// Proves SPEC §13: the 405 of the link's path carries no X-Portalgun-Answer.
		{name: "link 405", method: "PUT", req: raw1("PUT", linkHost, link.Path, "t="+spare, "Sec-Fetch-Site: same-origin", "Origin: null"), status: 405},
		// Proves SPEC §13: the 405 of the sign-out's path carries no X-Portalgun-Answer.
		{name: "logout 405", method: "GET", req: raw1("GET", linkHost, logoutPath, ""), status: 405},
		// Proves SPEC §13: the 401 carries X-Portalgun-Answer: session-required.
		{name: "no session", method: "GET", req: raw1("GET", linkHost, "/", ""), status: 401, answer: "session-required"},
		// Proves SPEC §13: the rule's 403 on the service's address carries X-Portalgun-Answer: refused.
		{name: "refused", method: "GET", req: raw1("GET", linkHost, "/", "", "Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty", cookieLine(cookie)), status: 403, answer: "refused"},
		// Proves SPEC §13: the rule's 403 under /.portalgun/ carries no X-Portalgun-Answer.
		{name: "refused own", method: "POST", req: raw1("POST", linkHost, logoutPath, "", "Sec-Fetch-Site: cross-site", cookieLine(cookie)), status: 403},
		// Proves SPEC §6 ("Before phase B is built", item 7): the 400 of an upgrade that is not a WebSocket's carries Cache-Control: no-store.
		{name: "upgrade 400", method: "GET", req: raw1("GET", linkHost, "/", "", "Upgrade: h2c", "Connection: Upgrade", cookieLine(cookie)), status: 400},
		// Proves SPEC §6 ("Before phase B is built", item 7): the 405 of CONNECT carries Cache-Control: no-store.
		{name: "connect 405", method: "CONNECT", req: "CONNECT " + linkHost + ":443 HTTP/1.1\r\nHost: " + linkHost + ":443\r\n\r\n", status: 405},
		// Proves SPEC §6 ("Before phase B is built", item 7): the 502 given in the service's place carries Cache-Control: no-store.
		{name: "bad gateway", method: "GET", req: raw1("GET", linkHost, "/drop", "", cookieLine(cookie)), status: 502},
		// Proves SPEC §6 ("Before phase B is built", item 7): the 504 given in the service's place carries Cache-Control: no-store.
		{name: "gateway timeout", method: "GET", req: raw1("GET", linkHost, "/hang", "", cookieLine(cookie)), status: 504},
		// Proves SPEC §6 ("Before phase B is built", item 7): the 408 of a body too slow carries Cache-Control: no-store.
		{name: "slow body", method: "POST", req: "POST /hang HTTP/1.1\r\nHost: " + linkHost + "\r\nSec-Fetch-Site: same-origin\r\nOrigin: https://" + linkHost +
			"\r\n" + cookieLine(cookie) + "\r\nContent-Length: 1000\r\n\r\n0123456789", status: 408},
		// Proves SPEC §13: the signed-out page carries no X-Portalgun-Answer.
		{name: "signed out", method: "POST", req: post(logoutPath, "", cookieLine(cookie)), status: 200},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.before != nil {
				c.before()
			}
			resp, _ := w.sendRaw(t, linkHost, c.method, c.req)
			if c.after != nil {
				c.after()
			}
			if resp.StatusCode != c.status {
				t.Fatalf("status %d; want %d", resp.StatusCode, c.status)
			}
			if got := resp.Header.Values("Cache-Control"); !slices.Equal(got, []string{"no-store"}) {
				t.Fatalf("Cache-Control %q", got)
			}
			var want []string
			if c.answer != "" {
				want = []string{c.answer}
			}
			if got := resp.Header.Values(headerAnswer); !slices.Equal(got, want) {
				t.Fatalf("X-Portalgun-Answer %q; want %q", got, want)
			}
		})
	}
	// Proves SPEC §6 ("Before phase B is built", item 7): an open name's answers are untouched: blue's own there carry none of a link name's headers.
	t.Run("open name", func(t *testing.T) {
		for _, c := range []struct {
			req    string
			status int
		}{
			{raw1("GET", openHost, "/", "", "Upgrade: h2c", "Connection: Upgrade"), 400},
			{raw1("GET", openHost, "/drop", ""), 502},
		} {
			resp, _ := w.sendRaw(t, openHost, "GET", c.req)
			if resp.StatusCode != c.status {
				t.Fatalf("status %d; want %d", resp.StatusCode, c.status)
			}
			for _, k := range []string{"Cache-Control", "Referrer-Policy", "X-Content-Type-Options", headerAnswer} {
				if v := resp.Header.Values(k); v != nil {
					t.Errorf("%d on an open name: %s %q", resp.StatusCode, k, v)
				}
			}
		}
	})
}

// ruleService records what it receives and answers as the test tells it:
// /cookies with Set-Cookie lines of blue's name beside its own,
// /answer with X-Portalgun-Answer, /policy with a content policy of its
// own, /ws101 with a WebSocket's 101 carrying all three, and anything else
// plainly.
type ruleService struct {
	mu   sync.Mutex
	seen []seenRequest
}

// serviceCookies are the Set-Cookie lines of /cookies, in order; those
// marked true are blue's and must not reach the browser.
func serviceCookies() []struct {
	line  string
	blues bool
} {
	return []struct {
		line  string
		blues bool
	}{
		{"own=1; Path=/", false},
		{link.CookieName + "=evil; Path=/; Secure; HttpOnly", true},
		{"__host-PORTALGUN.session=evil", true},
		{"=" + link.CookieName + "=evil", true},
		{" \t__Host-portalgun.other=evil", true},
		{link.CookieName + "; Path=/", true},
		{"__Host-portalgunx=2", false},
		{"own2=3; Max-Age=60", false},
	}
}

func (s *ruleService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.seen = append(s.seen, seenRequest{host: r.Host, uri: r.RequestURI, header: r.Header.Clone()})
	s.mu.Unlock()
	switch r.URL.Path {
	case "/cookies":
		for _, c := range serviceCookies() {
			w.Header().Add("Set-Cookie", c.line)
		}
	case "/answer":
		w.Header().Set(headerAnswer, "session-required")
	case "/policy":
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
	case "/ws101":
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Set-Cookie: " + link.CookieName + "=evil\r\nSet-Cookie: own=1\r\nX-Portalgun-Answer: refused\r\n\r\n")
		_ = brw.Flush()
		// Hold the connection until the browser's side ends it.
		_, _ = io.Copy(io.Discard, brw)
		return
	}
	_, _ = io.WriteString(w, "from the service")
}

func (s *ruleService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}

func (s *ruleService) last(t *testing.T) seenRequest {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.seen) == 0 {
		t.Fatal("the service received nothing")
	}
	return s.seen[len(s.seen)-1]
}

// startRules is a blue serving linkHost as a link name and openHost
// as an open one, both on a ruleService.
func startRules(t *testing.T) (*fixture, *ruleService) {
	t.Helper()
	svc := &ruleService{}
	srv := httptest.NewServer(svc)
	t.Cleanup(srv.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) { c.OwnUID = selfUID }})
	port := servicePort(t, srv)
	f.sendGrant(static(linkHost, grant.AccessRestricted, port), static(openHost, grant.AccessOpen, port))
	f.waitServing(linkHost, openHost)
	return f, svc
}

// Proves SPEC §6 ("What the service receives"; "Before phase B is built",
// item 7): on a link name the service never receives blue's cookie and
// receives every other cookie as it came and in order; it cannot set a
// cookie of blue's, while its own beside them arrive in order; its
// X-Portalgun-Answer is removed; and each of its answers carries one
// frame-ancestors line of blue's beside its own content policy. On an open
// name the service's answer is cleaned the same way, with no policy added.
func TestServiceSideOfALinkName(t *testing.T) {
	f, svc := startRules(t)
	_, token := f.makeLink(t, linkHost, link.DefaultOptions())
	cookie := f.confirm(t, linkHost, token)

	// Proves SPEC §6: the session cookie is removed before forwarding, and every other cookie passes as it came, in order, line by line.
	resp, _ := f.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/plain", "",
		"Cookie: a=1; "+link.CookieName+"="+cookie+"; b=\"two\"", "Cookie: c=3;d=4"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("with the session: %d", resp.StatusCode)
	}
	got := svc.last(t).header
	if v := got.Values("Cookie"); !slices.Equal(v, []string{"a=1; b=\"two\"", "c=3;d=4"}) {
		t.Fatalf("the service received the cookies %q", v)
	}
	for k, v := range got {
		if strings.Contains(strings.Join(v, ","), cookie) {
			t.Fatalf("the service received the session cookie's value in %s", k)
		}
	}
	// Proves SPEC §6: a request with blue's cookie alone reaches the service with no Cookie header.
	f.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/plain", "", cookieLine(cookie)))
	if v, ok := svc.last(t).header["Cookie"]; ok {
		t.Fatalf("the service received a Cookie header %q", v)
	}

	var wantKept []string
	for _, c := range serviceCookies() {
		if !c.blues {
			wantKept = append(wantKept, c.line)
		}
	}
	// Proves SPEC §6: a service's Set-Cookie of blue's name, in any case, trimmed, or with an empty name, is removed; its own lines arrive in order.
	resp, _ = f.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/cookies", "", cookieLine(cookie)))
	if v := resp.Header.Values("Set-Cookie"); !slices.Equal(v, wantKept) {
		t.Fatalf("Set-Cookie on the link name %q; want %q", v, wantKept)
	}
	if !logged(f.log, "service answer changed", "rule="+ruleServiceCookie, "lines=5") {
		t.Fatal("the removal is not logged")
	}
	for _, l := range f.log.all() {
		if strings.Contains(l, "evil") {
			t.Fatalf("a log line repeats the service's line: %s", l)
		}
	}
	// Proves SPEC §6 ("Proposed for phase O"): on an open name too a service's Set-Cookie of blue's name, in any form, is removed; its own lines arrive in order.
	resp, _ = f.sendRaw(t, openHost, "GET", raw1("GET", openHost, "/cookies", ""))
	if v := resp.Header.Values("Set-Cookie"); !slices.Equal(v, wantKept) {
		t.Fatalf("Set-Cookie on the open name %q; want %q", v, wantKept)
	}

	// Proves SPEC §6: a service's X-Portalgun-Answer is removed on the link name.
	resp, _ = f.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/answer", "", cookieLine(cookie)))
	if resp.StatusCode != http.StatusOK || len(resp.Header.Values(headerAnswer)) != 0 {
		t.Fatalf("X-Portalgun-Answer on the link name: %q", resp.Header.Values(headerAnswer))
	}
	// Proves SPEC §6 ("Proposed for phase O"): a service's X-Portalgun-Answer is removed on an open name too.
	resp, _ = f.sendRaw(t, openHost, "GET", raw1("GET", openHost, "/answer", ""))
	if resp.StatusCode != http.StatusOK || len(resp.Header.Values(headerAnswer)) != 0 {
		t.Fatalf("X-Portalgun-Answer on the open name: %q", resp.Header.Values(headerAnswer))
	}

	// Proves SPEC §6 ("Before phase B is built", item 7): blue adds one frame-ancestors line beside the service's own policy, never in its place.
	resp, _ = f.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/policy", "", cookieLine(cookie)))
	if v := resp.Header.Values("Content-Security-Policy"); !slices.Equal(v, []string{"default-src 'self'", "frame-ancestors 'self'"}) {
		t.Fatalf("content policy on the link name %q", v)
	}
	// Proves SPEC §6 ("Before phase B is built", item 7): every service answer on a link name carries the frame-ancestors line.
	resp, _ = f.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/plain", "", cookieLine(cookie)))
	if v := resp.Header.Values("Content-Security-Policy"); !slices.Equal(v, []string{"frame-ancestors 'self'"}) {
		t.Fatalf("content policy on the link name %q", v)
	}
	// Proves SPEC §6: on an open name no content policy is added.
	for _, p := range []string{"/policy", "/plain"} {
		resp, _ = f.sendRaw(t, openHost, "GET", raw1("GET", openHost, p, ""))
		want := []string(nil)
		if p == "/policy" {
			want = []string{"default-src 'self'"}
		}
		if v := resp.Header.Values("Content-Security-Policy"); !slices.Equal(v, want) {
			t.Fatalf("content policy on the open name %s: %q", p, v)
		}
	}

	// Proves SPEC §6: a WebSocket's 101 on a link name loses blue's cookie and X-Portalgun-Answer, keeps the service's own cookie, and carries the frame-ancestors line.
	rc := f.rawTo(t, linkHost)
	rc.write(raw1("GET", linkHost, "/ws101", "", append(upgradeLines(), "Origin: https://"+linkHost, cookieLine(cookie))...))
	r101, err := http.ReadResponse(rc.br, &http.Request{Method: "GET"})
	if err != nil || r101.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the WebSocket's answer: %v", err)
	}
	if v := r101.Header.Values("Set-Cookie"); !slices.Equal(v, []string{"own=1"}) {
		t.Fatalf("the 101's Set-Cookie %q", v)
	}
	if v := r101.Header.Values(headerAnswer); len(v) != 0 {
		t.Fatalf("the 101's X-Portalgun-Answer %q", v)
	}
	if v := r101.Header.Values("Content-Security-Policy"); !slices.Equal(v, []string{"frame-ancestors 'self'"}) {
		t.Fatalf("the 101's content policy %q", v)
	}
	// Proves SPEC §6 ("Proposed for phase O"): an open name's 101 loses blue's cookie and X-Portalgun-Answer, keeps the service's own cookie, and has no content policy added.
	ro := f.rawTo(t, openHost)
	ro.write(raw1("GET", openHost, "/ws101", "", append(upgradeLines(), "Origin: https://"+openHost)...))
	o101, err := http.ReadResponse(ro.br, &http.Request{Method: "GET"})
	if err != nil || o101.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the open name's WebSocket answer: %v", err)
	}
	if !slices.Equal(o101.Header.Values("Set-Cookie"), []string{"own=1"}) || len(o101.Header.Values(headerAnswer)) != 0 || len(o101.Header.Values("Content-Security-Policy")) != 0 {
		t.Fatalf("the open name's 101: %q", o101.Header)
	}

	// Proves SPEC §6: a refused request never reaches the service, so its answer sets no cookie.
	before := svc.count()
	resp, body := f.sendRaw(t, linkHost, "GET", raw1("GET", linkHost, "/cookies", "",
		"Sec-Fetch-Site: same-site", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty", "Origin: "+sibling, cookieLine(cookie)))
	wantOtherPage(t, resp, body, false)
	if svc.count() != before {
		t.Fatal("the service saw a refused request")
	}
}
