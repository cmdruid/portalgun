//go:build browsers

package browsers

import (
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// Proves SPEC §6 ("Proposed for phase O"): a page on a sibling portal cannot call a restricted portal with a bearer token or open a WebSocket on a visitor's session: the browser's preflight for an `Authorization` header gets blue's 401 and the request is never sent, and a WebSocket the browser sends the session cookie with is refused by the rule on requests other pages cause; both never reach the service, while the portal's own page opens a WebSocket with the session.
func TestBrowserBearerAndSocket(t *testing.T) {
	chromium, firefox := findChromium(t), findFirefox(t)
	w := startWorld(t, quickConfirm)
	p := startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), gateName, linkGateName, siblingName)
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())
	resultRe := regexp.MustCompile(`(?s)<pre id="out">DONE (.*?)</pre>`)

	run := func(name, bin string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			w.svc.reset()
			p.reset()
			t.Cleanup(func() {
				if t.Failed() {
					for _, r := range w.svc.linkRequests() {
						t.Logf("service saw on the restricted portal: %s %s %s", r.Method, r.Path, marks(r.Header))
					}
					t.Logf("portal-blue log:\n%s", tail(w.blueLog.String(), 4000))
				}
			})
			address, _ := w.linkNew(t)
			base := "https://" + linkGateName
			b := start(t, bin, proxyPort)
			open := func(u string) {
				t.Helper()
				if err := b.Open(u); err != nil {
					t.Fatalf("open %s: %v", u, err)
				}
			}
			result := func(what string) map[string]any {
				t.Helper()
				var got string
				if err := waitFor(step, what, func() bool {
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
				}); err != nil {
					t.Fatal(err)
				}
				var r map[string]any
				if err := json.Unmarshal([]byte(got), &r); err != nil || r["timeout"] == true {
					t.Fatalf("%s: result %q: %v", what, got, err)
				}
				return r
			}
			sibling := func(kind, path string) string {
				q := url.Values{"base": {base}, "path": {path}, "t": {strings.Repeat("k", 43)}}
				return "https://" + siblingName + "/attack/" + kind + "?" + q.Encode()
			}

			// The visitor signs in with a link, so the browser holds the
			// session cookie for the restricted portal.
			open(address)
			if err := b.Press("button"); err != nil {
				t.Fatalf("press: %v", err)
			}
			if s, err := b.Source(); err != nil || !strings.Contains(s, "service-page-ok") {
				t.Fatalf("landing page is %q (%v)", tail(s, 300), err)
			}
			reached := len(notFavicon(w.svc.linkRequests()))
			unchanged := func(what string) {
				t.Helper()
				got := notFavicon(w.svc.linkRequests())
				for _, r := range got[min(reached, len(got)):] {
					t.Errorf("ATTACK SUCCEEDED (%s): the service received %s %s with %s", what, r.Method, r.Path, marks(r.Header))
				}
				reached = len(got)
			}

			// Proves SPEC §6 ("Proposed for phase O"): a sibling page's fetch with an `Authorization: Bearer` header to a restricted portal fails at the browser's preflight (blue's 401), and the request never reaches the service.
			t.Run("fetch with a bearer token", func(t *testing.T) {
				open(sibling("fetchauth", "/api"))
				r := result("the fetch's result")
				if r["error"] == nil || r["status"] != nil {
					t.Errorf("the fetch with a bearer token was not refused: %v", r)
				}
				t.Logf("the script saw %v", r)
				unchanged("fetch with a bearer token")
			})

			// Proves SPEC §6 ("Proposed for phase O"): a sibling page's WebSocket to a restricted portal on which the visitor holds a session (the browser sends the cookie) is refused by the cross-site rule and never reaches the service.
			t.Run("sibling's WebSocket", func(t *testing.T) {
				open(sibling("ws", "/ws"))
				r := result("the WebSocket's result")
				if r["opened"] != false || r["closed"] != true {
					t.Errorf("the socket: %v, want never opened and closed", r)
				}
				t.Logf("the script saw %v", r)
				unchanged("WebSocket of a sibling")
			})

			// Proves SPEC §6 ("Proposed for phase O"): for contrast, the portal's own page opens a WebSocket with the session and it is served.
			t.Run("own WebSocket", func(t *testing.T) {
				open(base + "/own")
				r := result("the own page's result")
				if r["echo"] != "hello" || r["wsError"] != nil || r["error"] != nil {
					t.Errorf("own WebSocket: %v", r)
				}
			})
		})
	}
	run("chromium", chromium, startChromium)
	run("firefox", firefox, startFirefox)
}
