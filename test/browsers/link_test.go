//go:build browsers

package browsers

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"testing"
)

// Proves SPEC §6: a link's exchange in a real browser: the page uses nothing, the pressed button gives the session cookie, and the service receives blue's three headers.
func TestBrowserLink(t *testing.T) {
	t.Skip("phase N: waits for portalgun key/link (N5c)")
	chromium, firefox := findChromium(t), findFirefox(t)
	w := startWorld(t, quickConfirm)
	p := startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), gateName, linkGateName)
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())
	hex32 := regexp.MustCompile(`^[0-9a-f]{32}$`)

	run := func(name, bin string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			w.svc.reset()
			p.reset()
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("service saw: %+v", w.svc.linkRequests())
					t.Logf("portal-red log:\n%s\nportal-blue log:\n%s", tail(w.redLog.String(), 4000), tail(w.blueLog.String(), 4000))
				}
			})
			address, id := w.linkNew(t)
			base := "https://" + linkGateName
			b := start(t, bin, proxyPort)

			src := func(b driven) string {
				t.Helper()
				s, err := b.Source()
				if err != nil {
					t.Fatalf("source: %v", err)
				}
				return s
			}
			open := func(b driven, url string) {
				t.Helper()
				if err := b.Open(url); err != nil {
					t.Fatalf("open %s: %v", url, err)
				}
			}
			// pages are the requests for "/": a browser asks for an icon by
			// itself, and when it does is its own business.
			pages := func() (got []linkRequest) {
				for _, r := range w.svc.linkRequests() {
					if r.Path == "/" {
						got = append(got, r)
					}
				}
				return got
			}
			heard := func(want int, when string) {
				t.Helper()
				if n := len(pages()); n != want {
					t.Fatalf("%s: the service saw %d requests, want %d", when, n, want)
				}
			}

			// 2: no session.
			open(b, base+"/")
			if s := src(b); !strings.Contains(s, "A link is needed") {
				t.Fatalf("without a session the page is %q", s)
			}
			heard(0, "without a session")

			// 3: the link shows the confirmation page.
			open(b, address)
			s := src(b)
			if !strings.Contains(s, "<form") || !strings.Contains(s, "<button") || strings.Contains(s, "<script") {
				t.Fatalf("the confirmation page is %q", s)
			}
			heard(0, "opening the link")

			// 4: pressing, once the page has been served, lands on the
			// service's page.
			if err := b.Press("button"); err != nil {
				t.Fatalf("press: %v", err)
			}
			if u, err := b.URL(); err != nil || u != base+"/" {
				t.Fatalf("browser is on %q (%v), want %s/", u, err, base)
			}
			if s := src(b); !strings.Contains(s, "service-page-ok") {
				t.Fatalf("landing page is %q", s)
			}

			// 5: the headers the service received.
			reqs := pages()
			if len(reqs) != 1 {
				t.Fatalf("the service saw %d requests after the press, want 1", len(reqs))
			}
			h := reqs[0].Header
			if v := h.Values("X-Portalgun-Link"); len(v) != 1 || v[0] != id {
				t.Errorf("X-Portalgun-Link %q, want %q", v, id)
			}
			if v, ok := h["X-Portalgun-Payload"]; !ok || len(v) != 1 || v[0] != "" {
				t.Errorf("X-Portalgun-Payload %q, want one, empty", v)
			}
			if v := h.Values("X-Portalgun-Session"); len(v) != 1 || !hex32.MatchString(v[0]) {
				t.Errorf("X-Portalgun-Session %q, want 32 hex digits", v)
			}

			// 6: the cookie.
			cookies, err := b.Cookies()
			if err != nil {
				t.Fatalf("cookies: %v", err)
			}
			if len(cookies) != 1 {
				t.Fatalf("the browser holds %d cookies: %+v", len(cookies), cookies)
			}
			c := cookies[0]
			if c.Name != "__Host-portalgun.session" || !c.HTTPOnly || !c.Secure || !strings.EqualFold(c.SameSite, "Lax") ||
				c.Path != "/" || c.Domain != linkGateName || len(c.Value) != 43 {
				t.Errorf("cookie: %+v", c)
			}

			// 7: the link is spent, the session works.
			open(b, address)
			if s := src(b); !strings.Contains(s, "This link cannot be used") {
				t.Fatalf("the used link shows %q", s)
			}
			open(b, base+"/")
			if s := src(b); !strings.Contains(s, "service-page-ok") {
				t.Fatalf("with the session the page is %q", s)
			}
			heard(2, "after the session's second request")

			// 8: another browser has no session.
			other := start(t, bin, proxyPort)
			open(other, base+"/")
			if s := src(other); !strings.Contains(s, "A link is needed") {
				t.Fatalf("a fresh browser sees %q", s)
			}
			heard(2, "after a fresh browser")
		})
	}
	run("chromium", chromium, startChromium)
	run("firefox", firefox, startFirefox)
}
