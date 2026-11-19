//go:build browsers

package browsers

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The wildcard portal of the phase P world: *.sites.example.test, open, one
// service behind every name, which answers by Host.
const (
	sitesBase  = "sites.example.test"
	sitesAlpha = "alpha." + sitesBase
	sitesBeta  = "beta." + sitesBase
)

// addWildPortal opens the wildcard portal with the admin's commands, as an
// operator does: `open --open --wildcard sites`, its CAA record published
// (the delegation is what the world's resolver answers), `verify`.
func addWildPortal(t *testing.T, w *world, must func(int, ...string) string, dns *records) {
	t.Helper()
	svc := httptest.NewServer(sitesHandler())
	t.Cleanup(svc.Close)
	port := strconv.Itoa(svc.Listener.Addr().(*net.TCPAddr).Port)
	out := must(0, "open", "private", port, "--open", "--wildcard", "sites")
	prefix := sitesBase + ". CAA 0 issue "
	var caaValue string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			caaValue = strings.Trim(strings.TrimPrefix(line, prefix), `"`)
		}
	}
	if caaValue == "" {
		t.Fatalf("open --wildcard printed no CAA record:\n%s", out)
	}
	dns.publish(sitesBase, caaValue)
	must(0, "verify", "*."+sitesBase)
}

// sitesHandler is the name-routing service behind the wildcard portal: each
// site's page says which site it is; /two asks another site who it is; and
// /cookie tries to plant blue's session cookie for the zone.
func sitesHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/id", idHandler)
	page := func(body string) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Cache-Control", "no-store")
			rw.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(rw, body)
		}
	}
	mux.HandleFunc("/two", page(twoSitesPage))
	mux.HandleFunc("/cookie", page(cookiePage))
	mux.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(rw, `<!doctype html><meta charset="utf-8"><title>site</title><p id="site">site %s</p>`, html.EscapeString(hostOf(r)))
	})
	return mux
}

// twoSitesPage asks its own site and the site in ?b who they are, one after
// the other and then at once, and writes the answers.
const twoSitesPage = `<!doctype html><meta charset="utf-8"><title>two</title><pre id="out">pending</pre><script>
"use strict";
const Q = new URLSearchParams(location.search), names = [location.host, Q.get("b")];
const out = document.getElementById("out"), results = [];
async function get(n, i) {
  try {
    const x = await fetch("https://" + n + "/id?i=" + i, {cache: "no-store"});
    const j = await x.json();
    results.push({asked: n, host: j.host, status: x.status});
  } catch (e) { results.push({asked: n, error: String(e && e.message || e)}); }
}
(async () => {
  for (const n of names) await get(n, 0);
  await Promise.all([1, 2].flatMap(i => names.map(n => get(n, i))));
  out.textContent = "DONE " + JSON.stringify({results: results});
})();
</script>`

// cookiePage tries to set blue's session cookie, by its __Host- name, for
// the zone and for its own site, and reports what document.cookie shows.
const cookiePage = `<!doctype html><meta charset="utf-8"><title>cookie</title><pre id="out">pending</pre><script>
"use strict";
const out = document.getElementById("out"), r = {before: document.cookie};
for (const c of [
  "__Host-portalgun.session=planted-zone; Path=/; Secure; SameSite=Lax; Domain=example.test",
  "__Host-portalgun.session=planted-zone2; Path=/; Secure; Domain=.example.test",
  "__Host-portalgun.session=planted-own; Path=/; Secure; SameSite=Lax",
]) { try { document.cookie = c; } catch (e) { r.error = String(e); } }
r.after = document.cookie;
out.textContent = "DONE " + JSON.stringify(r);
</script>`

// Proves SPEC §6 ("Proposed for phase P"): headless Chromium and Firefox load two sites under one wildcard portal, each with its own content by Host, over one wildcard certificate, with no certificate error and no 421 surfacing to the page, and a page on a site cannot read or set the __Host- session cookie blue gave a visitor of a restricted portal in the same zone (P-C10, "Cookies").
func TestBrowserWildcardPortal(t *testing.T) {
	chromium, firefox := findChromium(t), findFirefox(t)
	w := startWorldWith(t, quickConfirm, worldOptions{wildPortal: true})
	p := startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), gateName, linkGateName, siblingName, sitesAlpha, sitesBeta)
	fr := startFront(t, fmt.Sprintf("127.0.0.1:%d", tlsPort))
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())
	resultRe := regexp.MustCompile(`(?s)<pre id="out">DONE (.*?)</pre>`)

	// One certificate, for the label's wildcard, serves both sites.
	leafFor := func(name string) string {
		t.Helper()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort),
			&tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatalf("handshake for %s: %v", name, err)
		}
		defer c.Close()
		leaf := c.ConnectionState().PeerCertificates[0]
		if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "*."+sitesBase {
			t.Fatalf("the certificate for %s names %v, want only *.%s", name, leaf.DNSNames, sitesBase)
		}
		return string(leaf.Raw)
	}
	if leafFor(sitesAlpha) != leafFor(sitesBeta) {
		t.Fatal("the two sites are served different certificates")
	}

	run := func(name, bin, port string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			began := time.Now()
			w.svc.reset()
			p.reset()
			fr.reset()
			was, _ := blue421s(w.blueLog.String())
			t.Cleanup(func() {
				t.Logf("%s took %s", name, time.Since(began).Round(time.Second))
				if t.Failed() {
					t.Logf("portal-blue log:\n%s", tail(w.blueLog.String(), 4000))
				}
			})
			b := start(t, bin, port)
			open := func(u string) {
				t.Helper()
				if err := b.Open(u); err != nil {
					t.Fatalf("open %s: %v", u, err)
				}
			}
			source := func() string {
				t.Helper()
				s, err := b.Source()
				if err != nil {
					t.Fatalf("source: %v", err)
				}
				return s
			}
			result := func(what string, into any) {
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
				if err := json.Unmarshal([]byte(got), into); err != nil {
					t.Fatalf("%s: %q: %v", what, got, err)
				}
			}
			sessionOf := func() (value string, others []drivenCookie) {
				t.Helper()
				cs, err := b.Cookies()
				if err != nil {
					t.Fatal(err)
				}
				for _, c := range cs {
					if strings.TrimPrefix(c.Domain, ".") == linkGateName && c.Name == "__Host-portalgun.session" {
						value = c.Value
					} else {
						others = append(others, c)
					}
				}
				return value, others
			}

			// Each site shows its own page.
			for _, s := range []string{sitesAlpha, sitesBeta} {
				open("https://" + s + "/")
				if src := source(); !strings.Contains(src, `<p id="site">site `+s+`</p>`) {
					t.Fatalf("%s shows %q", s, tail(src, 300))
				}
			}
			// One site's page asks the other, on whatever connection the
			// browser chooses: every answer is the site asked, none an error.
			open("https://" + sitesAlpha + "/two?" + url.Values{"b": {sitesBeta}}.Encode())
			var two struct {
				Results []struct {
					Asked, Host, Error string
					Status             int
				} `json:"results"`
			}
			result("the two sites' answers", &two)
			if len(two.Results) != 6 {
				t.Errorf("%d answers, want 6: %+v", len(two.Results), two.Results)
			}
			for _, a := range two.Results {
				if a.Error != "" || a.Status != 200 || a.Host != a.Asked {
					t.Errorf("a request for %s got %+v", a.Asked, a)
				}
			}
			now, _ := blue421s(w.blueLog.String())
			for _, l := range now[len(was):] {
				if strings.Contains(l, sitesBase) {
					t.Errorf("blue answered a site's request with 421: %s", l)
				}
			}
			if strings.HasPrefix(port, "direct:") {
				t.Logf("connections by server name: %v", fr.report())
			}

			// The visitor signs in to the restricted portal by a link.
			address, _ := w.linkNew(t)
			open(address)
			if err := b.Press("button"); err != nil {
				t.Fatalf("press: %v", err)
			}
			if src := source(); !strings.Contains(src, "service-page-ok") {
				t.Fatalf("the signed-in page is %q", tail(src, 300))
			}
			session, _ := sessionOf()
			if session == "" {
				t.Fatal("the browser holds no session cookie for the restricted portal")
			}

			// A site's page tries to read and to plant that cookie.
			open("https://" + sitesAlpha + "/cookie")
			var r struct{ Before, After, Error string }
			result("the cookie page's result", &r)
			t.Logf("the site's page saw document.cookie %q before and %q after", r.Before, r.After)
			if strings.Contains(r.Before, session) || strings.Contains(r.After, session) {
				t.Error("a site's page read the restricted portal's session")
			}
			// Back on the restricted portal (Firefox lists the cookies of the
			// page it shows): the visitor is still signed in, with the same
			// cookie, and no cookie of the site's reaches the portal.
			open("https://" + linkGateName + "/")
			if src := source(); !strings.Contains(src, "service-page-ok") {
				t.Fatalf("after the site's page the session no longer works: %q", tail(src, 300))
			}
			got, others := sessionOf()
			if got != session {
				t.Errorf("the restricted portal's session cookie changed: %q", got)
			}
			for _, c := range others {
				if strings.Contains(c.Value, "planted") && strings.TrimPrefix(c.Domain, ".") != sitesAlpha {
					t.Errorf("a site's page planted a cookie beyond its own site: %+v", c)
				}
			}
			for _, q := range notFavicon(w.svc.linkRequests()) {
				if strings.Contains(q.Header.Get("Cookie"), "planted") {
					t.Errorf("the restricted portal's service received a planted cookie: %q", q.Header.Get("Cookie"))
				}
			}
		})
	}
	for _, c := range []struct{ mode, port string }{{"direct", "direct:" + fr.port()}, {"proxied", proxyPort}} {
		run("chromium-"+c.mode, chromium, c.port, startChromium)
		run("firefox-"+c.mode, firefox, c.port, startFirefox)
	}
}
