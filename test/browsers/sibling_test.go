//go:build browsers

package browsers

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// attackHead and attackTail wrap an attack's script. The script writes what
// it saw into the element out, as "DONE" and JSON, and the test waits for
// that text. base, path and t come from the page's query.
const (
	attackHead = `<!doctype html><meta charset="utf-8"><title>attack</title><pre id="out">pending</pre><script>
"use strict";
const Q = new URLSearchParams(location.search), BASE = Q.get("base"), PATH = Q.get("path") || "/", TOK = Q.get("t") || "x";
const out = document.getElementById("out");
function done(r) { out.textContent = "DONE " + JSON.stringify(r); }
setTimeout(() => { if (out.textContent === "pending") done({timeout: true}); }, 25000);
`
	attackTail = `</script>`
)

// attacks are the scripts of the hijacked sibling's pages, by kind.
func attacks() map[string]string {
	return map[string]string{
		// A fetch with the visitor's credentials, both ways a script may ask
		// for a cross-origin answer.
		"fetch": `(async () => { const r = {};
  for (const mode of ["no-cors", "cors"]) {
    try { const x = await fetch(BASE + PATH, {credentials: "include", mode: mode}); const b = await x.text();
      r[mode] = {type: x.type, status: x.status, body: b.length}; }
    catch (e) { r[mode] = {error: String(e && e.message || e)}; }
  }
  done(r); })();`,
		// A form-encoded POST with credentials.
		"post": `(async () => { const r = {};
  try { const x = await fetch(BASE + PATH, {method: "POST", credentials: "include", mode: "no-cors",
      headers: {"Content-Type": "application/x-www-form-urlencoded"}, body: "a=b"});
    const b = await x.text(); r["no-cors"] = {type: x.type, status: x.status, body: b.length}; }
  catch (e) { r["no-cors"] = {error: String(e && e.message || e)}; }
  done(r); })();`,
		// A form posted by script; the browser navigates to the answer.
		"form": `const f = document.createElement("form"); f.method = "post"; f.action = BASE + PATH;
const i = document.createElement("input"); i.type = "hidden"; i.name = "t"; i.value = TOK; f.appendChild(i);
document.body.appendChild(f); f.submit();`,
		// A fetch carrying a bearer token, which a browser's preflight must
		// ask about first.
		"fetchauth": `(async () => { const r = {};
  try { const x = await fetch(BASE + PATH, {mode: "cors", headers: {"Authorization": "Bearer " + TOK}}); r.status = x.status; await x.text(); }
  catch (e) { r.error = String(e && e.message || e); }
  done(r); })();`,
		"ws": `const r = {opened: false, closed: false}; const ws = new WebSocket(BASE.replace("https:", "wss:") + PATH);
ws.onopen = () => { r.opened = true; ws.close(); };
ws.onerror = () => { r.error = true; };
ws.onclose = e => { r.closed = true; r.code = e.code; done(r); };`,
		"frame": `const f = document.createElement("iframe");
f.onload = () => { let readable = false; try { readable = !!f.contentDocument; } catch (e) {} done({loaded: true, readable: readable}); };
f.src = BASE + PATH; document.body.appendChild(f);`,
		// The script given, run on the sibling's page (the double-click of
		// doubleclick_test.go).
		"eval": `(async () => { try { const r = await eval(Q.get("js")); done({r: r}); } catch (e) { done({error: String(e)}); } })();`,
		// A plain link, followed by the test with a real click.
		"link": `const a = document.createElement("a"); a.id = "go"; a.href = BASE + PATH; a.textContent = "go to the service";
document.body.appendChild(a); done({ready: true});`,
	}
}

// siblingHandler serves the hijacked sibling.
func (s *service) siblingHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(rw http.ResponseWriter, r *http.Request) { io.WriteString(rw, "pong") })
	for kind, script := range attacks() {
		page := attackHead + script + attackTail
		mux.HandleFunc("/attack/"+kind, func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Cache-Control", "no-store")
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(rw, page)
		})
	}
	return mux
}

// ownPage is a page of the link name's own, whose script uses the name
// itself: a GET, a POST and a WebSocket.
const ownPage = `<!doctype html><meta charset="utf-8"><title>own</title><pre id="out">pending</pre><script>
"use strict";
const out = document.getElementById("out"), r = {};
function done() { out.textContent = "DONE " + JSON.stringify(r); }
(async () => {
  try {
    const g = await fetch("/own-get", {cache: "no-store"}); r.get = [g.status, await g.text()];
    const p = await fetch("/own-post", {method: "POST", body: "a=b", headers: {"Content-Type": "application/x-www-form-urlencoded"}, cache: "no-store"});
    r.post = [p.status, await p.text()];
    await new Promise(resolve => {
      const ws = new WebSocket("wss://" + location.host + "/ws");
      ws.onopen = () => ws.send("hello");
      ws.onmessage = e => { r.echo = e.data; ws.close(); };
      ws.onerror = () => { r.wsError = true; };
      ws.onclose = resolve;
    });
  } catch (e) { r.error = String(e && e.message || e); }
  done();
})();
</script>`

// workerPage registers a service worker and says when it controls the page.
const workerPage = `<!doctype html><meta charset="utf-8"><title>worker</title><pre id="out">pending</pre><script>
"use strict";
const out = document.getElementById("out"), r = {};
function done() { out.textContent = "DONE " + JSON.stringify(r); }
setTimeout(() => { if (out.textContent === "pending") { r.timeout = true; done(); } }, 25000);
(async () => {
  try {
    const reg = await navigator.serviceWorker.register("/sw.js", {scope: "/"});
    await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) {
      await new Promise(resolve => navigator.serviceWorker.addEventListener("controllerchange", resolve));
    }
    r.controlled = !!navigator.serviceWorker.controller;
    r.state = reg.active && reg.active.state;
  } catch (e) { r.error = String(e && e.message || e); }
  done();
})();
</script>`

// workerScript answers GET requests by fetching them, and leaves every
// other request alone (SPEC §6).
const workerScript = `self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", e => {
  if (e.request.method === "GET") e.respondWith(fetch(e.request));
});
`

// notFavicon leaves out a browser's own requests for an icon.
func notFavicon(rs []linkRequest) (got []linkRequest) {
	for _, r := range rs {
		if r.Path != "/favicon.ico" {
			got = append(got, r)
		}
	}
	return got
}

// marks is the header lines by which a request says where it came from.
func marks(h http.Header) string {
	return fmt.Sprintf("Sec-Fetch-Site=%q Sec-Fetch-Mode=%q Sec-Fetch-Dest=%q Origin=%q",
		h.Get("Sec-Fetch-Site"), h.Get("Sec-Fetch-Mode"), h.Get("Sec-Fetch-Dest"), h.Get("Origin"))
}

// Proves SPEC §6: with a visitor signed in to a link name, a hijacked page on a sibling name in the same zone cannot use the visitor's session by fetch, form, WebSocket, frame, a link of its own or signing out; and the name's own pages, a followed link and a worker that answers only GET keep working.
func TestBrowserSibling(t *testing.T) {
	chromium, firefox := findChromium(t), findFirefox(t)
	w := startWorld(t, quickConfirm)
	p := startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), gateName, linkGateName, siblingName)
	siblingAttacks(t, siblingCase{w: w, p: p, link: linkGateName, open: gateName, attacker: siblingName}, chromium, firefox)
}

// siblingCase is a world and the three names the sibling attacks are made
// among: the link name attacked, the open name probed for what an unrefused
// request looks like, and the name whose page the attacker has taken over.
type siblingCase struct {
	w        *world
	p        *proxy
	link     string
	open     string
	attacker string
	// port, if set, is what a browser is launched with in place of the
	// proxy's port (see chromiumCmdTrusting).
	port string
}

// siblingAttacks runs the attacks of a hijacked page on sc.attacker against a
// visitor signed in to sc.link, in both browsers.
func siblingAttacks(t *testing.T, sc siblingCase, chromium, firefox string) {
	w, p := sc.w, sc.p
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())
	if sc.port != "" {
		proxyPort = sc.port
	}
	resultRe := regexp.MustCompile(`(?s)<pre id="out">DONE (.*?)</pre>`)

	run := func(name, bin string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			began := time.Now()
			w.svc.reset()
			p.reset()
			t.Cleanup(func() {
				t.Logf("%s took %s", name, time.Since(began).Round(time.Second))
				if t.Failed() {
					for _, r := range w.svc.linkRequests() {
						t.Logf("service saw on the link name: %s %s %s", r.Method, r.Path, marks(r.Header))
					}
					t.Logf("portal-blue log:\n%s", tail(w.blueLog.String(), 4000))
				}
			})
			address, id := w.linkNew(t)
			base := "https://" + sc.link
			b := start(t, bin, proxyPort)

			open := func(b driven, u string) {
				t.Helper()
				if err := b.Open(u); err != nil {
					t.Fatalf("open %s: %v", u, err)
				}
			}
			source := func(b driven) string {
				t.Helper()
				s, err := b.Source()
				if err != nil {
					t.Fatalf("source: %v", err)
				}
				return s
			}
			// sibling is the address of an attack page; target is the name it
			// attacks, and path what it asks for there.
			sibling := func(kind, target, path string, more ...string) string {
				q := url.Values{"base": {"https://" + target}, "path": {path}}
				for i := 0; i+1 < len(more); i += 2 {
					q.Set(more[i], more[i+1])
				}
				return "https://" + sc.attacker + "/attack/" + kind + "?" + q.Encode()
			}
			// result waits for what the page's script wrote, and decodes it.
			result := func(b driven, what string) map[string]any {
				t.Helper()
				var got string
				err := waitFor(step, what, func() bool {
					s, err := b.Source()
					if err != nil {
						return false
					}
					m := resultRe.FindStringSubmatch(s)
					if m == nil {
						return false
					}
					got = html.UnescapeString(m[1])
					return true
				})
				if err != nil {
					t.Fatalf("%v; the page is %q", err, tail(source(b), 600))
				}
				var r map[string]any
				if err := json.Unmarshal([]byte(got), &r); err != nil {
					t.Fatalf("%s: result %q: %v", what, got, err)
				}
				if r["timeout"] == true {
					t.Fatalf("%s: the script did not finish: %s", what, got)
				}
				return r
			}
			// shows waits until the browser's page contains word.
			shows := func(b driven, what, word string) {
				t.Helper()
				if err := waitFor(step, what, func() bool {
					s, err := b.Source()
					return err == nil && strings.Contains(s, word)
				}); err != nil {
					u, _ := b.URL()
					t.Fatalf("%v; the browser is on %q", err, u)
				}
			}
			// reached is how many requests the service has received on the
			// link name; unchanged says that nothing came since before.
			reached := func() int { return len(notFavicon(w.svc.linkRequests())) }
			before := 0
			unchanged := func(t *testing.T, what string) {
				t.Helper()
				got := notFavicon(w.svc.linkRequests())
				for _, r := range got[min(before, len(got)):] {
					t.Errorf("ATTACK SUCCEEDED (%s): the service received %s %s with %s, Cookie header present: %v, X-Portalgun-Link %q",
						what, r.Method, r.Path, marks(r.Header), r.Header.Get("Cookie") != "", r.Header.Get("X-Portalgun-Link"))
				}
				before = len(got)
			}
			lastPage := func() linkRequest {
				t.Helper()
				got := notFavicon(w.svc.linkRequests())
				if len(got) == 0 {
					t.Fatal("the service received nothing on the link name")
				}
				return got[len(got)-1]
			}
			session := func() string {
				t.Helper()
				cs, err := b.Cookies()
				if err != nil || len(cs) != 1 {
					t.Fatalf("the browser's cookies: %+v, %v; want exactly the session's", cs, err)
				}
				return cs[0].Value
			}
			// stillSignedIn says the visitor's own session reaches the
			// service, as the link made first, and is the cookie it was.
			var cookie string
			stillSignedIn := func(t *testing.T, what string) {
				t.Helper()
				open(b, base+"/")
				if s := source(b); !strings.Contains(s, "service-page-ok") {
					t.Fatalf("%s: the visitor's session no longer works; the page is %q", what, tail(s, 300))
				}
				if got := lastPage().Header.Get("X-Portalgun-Link"); got != id {
					t.Errorf("%s: the service received X-Portalgun-Link %q, want the visitor's %q", what, got, id)
				}
				if got := session(); got != cookie {
					t.Errorf("%s: the visitor's session cookie changed", what)
				}
				before = reached()
			}

			// The visitor signs in: the link, its page, the button,
			// the service.
			open(b, address)
			if err := b.Press("button"); err != nil {
				t.Fatalf("press: %v", err)
			}
			if u, err := b.URL(); err != nil || u != base+"/" {
				t.Fatalf("after the button the browser is on %q (%v), want %s/", u, err, base)
			}
			if s := source(b); !strings.Contains(s, "service-page-ok") {
				t.Fatalf("landing page is %q", s)
			}
			cookie = session()
			before = reached()

			// Proves SPEC §6: a sibling page's fetch with credentials, no-cors or cors, is refused by blue and reads nothing.
			t.Run("fetch", func(t *testing.T) {
				open(b, sibling("fetch", sc.link, "/victim?case=1"))
				r := result(b, "the fetch attack's result")
				if m, _ := r["no-cors"].(map[string]any); m["error"] == nil && (m["type"] != "opaque" || m["status"] != 0.0 || m["body"] != 0.0) {
					t.Errorf("no-cors fetch read something: %v", m)
				}
				if m, _ := r["cors"].(map[string]any); m["error"] == nil {
					t.Errorf("the cors fetch was not an error: %v", m)
				}
				t.Logf("the script saw %v", r)
				unchanged(t, "fetch with credentials")
			})

			// Proves SPEC §6: a sibling page's form-encoded POST with credentials is refused by blue.
			t.Run("post", func(t *testing.T) {
				open(b, sibling("post", sc.link, "/victim?case=2"))
				r := result(b, "the POST attack's result")
				if m, _ := r["no-cors"].(map[string]any); m["error"] == nil && (m["type"] != "opaque" || m["status"] != 0.0 || m["body"] != 0.0) {
					t.Errorf("no-cors POST read something: %v", m)
				}
				t.Logf("the script saw %v", r)
				unchanged(t, "POST with credentials")
			})

			// Proves SPEC §6: a form a sibling page posts to a link name is refused, and the browser shows blue's Refused page.
			t.Run("form", func(t *testing.T) {
				open(b, sibling("form", sc.link, "/victim?case=3"))
				shows(b, "blue's Refused page", "<h1>Refused</h1>")
				if u, _ := b.URL(); u != base+"/victim?case=3" {
					t.Errorf("the browser is on %q", u)
				}
				unchanged(t, "form posted to the link name")
			})

			// Proves SPEC §6: a sibling page's WebSocket to a link name is refused by its Origin, and the service sees no upgrade.
			t.Run("websocket", func(t *testing.T) {
				open(b, sibling("ws", sc.link, "/ws"))
				r := result(b, "the WebSocket attack's result")
				if r["opened"] != false || r["closed"] != true {
					t.Errorf("the socket: %v, want never opened and closed", r)
				}
				t.Logf("the script saw %v", r)
				unchanged(t, "WebSocket")
			})

			// Proves SPEC §6: a sibling page's frame of a link name is refused, so the service's page is not shown in it.
			t.Run("frame", func(t *testing.T) {
				open(b, sibling("frame", sc.link, "/"))
				r := result(b, "the frame attack's result")
				if r["readable"] != false {
					t.Errorf("the script could read the frame: %v", r)
				}
				t.Logf("the script saw %v", r)
				unchanged(t, "frame")
			})

			// Proves SPEC §6: a link of the attacker's, confirmed by a form a sibling page posts, is refused; the visitor keeps the session of the first link and the attacker's link keeps its use.
			t.Run("attacker's link", func(t *testing.T) {
				address2, id2 := w.linkNew(t)
				token := address2[strings.Index(address2, "t=")+2:]
				open(b, sibling("form", sc.link, "/.portalgun/link", "t", token))
				shows(b, "blue's Refused page", "<h1>Refused</h1>")
				unchanged(t, "confirming the attacker's link")
				stillSignedIn(t, "after the attacker's confirmation")
				other := start(t, bin, proxyPort)
				open(other, address2)
				if err := other.Press("button"); err != nil {
					t.Fatalf("press: %v", err)
				}
				if s := source(other); !strings.Contains(s, "service-page-ok") {
					t.Fatalf("the attacker's link, confirmed in a fresh browser, shows %q", tail(s, 300))
				}
				if got := lastPage().Header.Get("X-Portalgun-Link"); got != id2 {
					t.Errorf("the fresh browser's request carried X-Portalgun-Link %q, want %q", got, id2)
				}
				before = reached()
			})

			// Proves SPEC §6: signing out by a form a sibling page posts is refused, and the visitor's session still works.
			t.Run("sign-out", func(t *testing.T) {
				open(b, sibling("form", sc.link, "/.portalgun/logout"))
				shows(b, "blue's Refused page", "<h1>Refused</h1>")
				unchanged(t, "signing out")
				stillSignedIn(t, "after the sibling's sign-out")
			})

			// Proves SPEC §6: a plain link on a sibling page, followed, reaches the service with the visitor's session.
			followed := func(t *testing.T, what string) {
				t.Helper()
				open(b, sibling("link", sc.link, "/"))
				result(b, "the link page")
				if err := b.Press("#go"); err != nil {
					t.Fatalf("%s: press: %v", what, err)
				}
				if u, _ := b.URL(); u != base+"/" {
					t.Fatalf("%s: the browser is on %q, want %s/", what, u, base)
				}
				if s := source(b); !strings.Contains(s, "service-page-ok") {
					t.Fatalf("%s: the followed link shows %q", what, tail(s, 300))
				}
				if n := reached() - before; n != 1 {
					t.Errorf("%s: the service received %d requests, want 1", what, n)
				}
				r := lastPage()
				if got := r.Header.Get("X-Portalgun-Link"); got != id {
					t.Errorf("%s: X-Portalgun-Link %q, want the visitor's %q", what, got, id)
				}
				t.Logf("%s: the followed link arrived as %s", what, marks(r.Header))
				before = reached()
			}
			t.Run("followed link", func(t *testing.T) { followed(t, "followed link") })

			// Proves SPEC §6: the link name's own page can fetch, POST and open a WebSocket to its own name.
			t.Run("own page", func(t *testing.T) {
				open(b, base+"/own")
				r := result(b, "the own page's result")
				if g, _ := r["get"].([]any); len(g) != 2 || g[0] != 200.0 || g[1] != "own-ok" {
					t.Errorf("own GET: %v", r)
				}
				if g, _ := r["post"].([]any); len(g) != 2 || g[0] != 200.0 || g[1] != "own-ok" {
					t.Errorf("own POST: %v", r)
				}
				if r["echo"] != "hello" || r["wsError"] != nil || r["error"] != nil {
					t.Errorf("own WebSocket: %v", r)
				}
				before = reached()
			})

			// What a request of these shapes looks like when nothing refuses
			// it: the same attacks, made at the open name, whose service
			// records the headers.
			t.Run("probe", func(t *testing.T) {
				for _, c := range []struct{ kind, path string }{
					{"fetch", "/victim?case=1"}, {"post", "/victim?case=2"}, {"form", "/victim?case=3"},
					{"ws", "/ws"}, {"frame", "/victim?case=5"}, {"form", "/.portalgun/logout"},
				} {
					open(b, sibling(c.kind, sc.open, c.path))
					if c.kind == "form" {
						shows(b, "the open name's answer", "probed")
					} else {
						result(b, "the probe's result")
					}
				}
				for _, r := range w.svc.probeRequests() {
					t.Logf("an unrefused request to the open name: %s %s %s", r.Method, r.Path, marks(r.Header))
				}
			})

			// Proves SPEC §6: with a service worker that answers only GET installed and controlling the link name's pages, a sibling's form post is still refused and a followed link still reaches the service.
			t.Run("service worker", func(t *testing.T) {
				open(b, base+"/sw-page")
				r := result(b, "the worker page's result")
				if r["controlled"] != true || r["error"] != nil {
					t.Fatalf("the worker did not come to control the page: %v", r)
				}
				before = reached()
				open(b, sibling("form", sc.link, "/victim?case=9"))
				shows(b, "blue's Refused page", "<h1>Refused</h1>")
				unchanged(t, "form posted with a worker installed")
				stillSignedIn(t, "with a worker installed")
				followed(t, "followed link with a worker installed")
			})
		})
	}
	run("chromium", chromium, startChromium)
	run("firefox", firefox, startFirefox)
}
