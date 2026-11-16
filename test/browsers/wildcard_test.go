//go:build browsers

package browsers

import (
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The names of the wildcard world, under *.apps.example.test: three fixed
// names of mode open (the last the one that plays another name's sibling) and
// a fixed name of mode link.
const (
	wildLabel   = "apps"
	wildBase    = wildLabel + ".example.test"
	wildOpen    = "open." + wildBase
	wildOpen2   = "docs." + wildBase
	wildSibling = "sibling." + wildBase
	wildLink    = "link." + wildBase
)

// addWildcard does what an operator does for the wildcard world with the
// admin's commands: it adds the wildcard, publishes its records (the
// delegation is what the world's resolver answers), verifies it, and adds
// the fixed names. The open names lead to the test service on a port of
// their own, which the static name's port is not; the link name has one
// more.
func addWildcard(t *testing.T, w *world, must func(int, ...string) string, dns *records, k *kernel, gatePort string) {
	t.Helper()
	gate, err := strconv.Atoi(gatePort)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(avoid ...int) int {
		for {
			svc := httptest.NewServer(w.svc.wildHandler())
			port := svc.Listener.Addr().(*net.TCPAddr).Port
			if !slices.Contains(avoid, port) {
				t.Cleanup(svc.Close)
				return port
			}
			svc.Close()
		}
	}
	fixed := serve(gate)
	// The link name has a listener of its own: the admin refuses a protected
	// name on an open name's destination (SPEC §6).
	linkFixed := serve(gate, fixed)
	fixedPort := strconv.Itoa(fixed)

	out := must(0, "machine", "wildcard", "private", "--label", wildLabel, "--account", "svc:"+strconv.Itoa(svcUID))
	prefix := wildBase + ". CAA 0 issue "
	var caaValue string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			caaValue = strings.Trim(strings.TrimPrefix(line, prefix), `"`)
		}
	}
	if caaValue == "" {
		t.Fatalf("machine wildcard printed no CAA record:\n%s", out)
	}
	dns.publish(wildBase, caaValue)
	must(0, "verify", "*."+wildBase)
	must(0, "open", "--name", "open."+wildLabel, "--on", "private", "--to", "port:"+fixedPort, "--access", "public")
	must(0, "open", "--name", "docs."+wildLabel, "--on", "private", "--to", "port:"+fixedPort, "--access", "public")
	must(0, "open", "--name", "sibling."+wildLabel, "--on", "private", "--to", "port:"+fixedPort, "--access", "public")
	must(0, "open", "--name", "link."+wildLabel, "--on", "private", "--to", "port:"+strconv.Itoa(linkFixed), "--access", "link")
}

// idHandler answers with the name the request was made for, and lets a page
// of another name read it.
func idHandler(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Access-Control-Allow-Origin", "*")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(map[string]string{"host": hostOf(r)})
}

// wildHandler is the test service of the wildcard world, one service behind
// every name: it records each request by its name and answers as the name's
// own kind does.
func (s *service) wildHandler() http.Handler {
	link := s.linkHandler()
	open := http.NewServeMux()
	open.HandleFunc("/id", idHandler)
	open.HandleFunc("/reuse", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		rw.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(rw, reusePage)
	})
	open.Handle("/", s.nameHandler())
	sibling := http.NewServeMux()
	sibling.HandleFunc("/id", idHandler)
	sibling.Handle("/", s.siblingHandler())
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		host := hostOf(r)
		s.mu.Lock()
		if s.byHost == nil {
			s.byHost = map[string][]linkRequest{}
		}
		s.byHost[host] = append(s.byHost[host], linkRequest{Path: r.URL.Path, Method: r.Method, Header: r.Header.Clone()})
		s.mu.Unlock()
		switch host {
		case wildLink:
			link.ServeHTTP(rw, r)
		case gateName, wildOpen, wildOpen2:
			open.ServeHTTP(rw, r)
		default:
			sibling.ServeHTTP(rw, r)
		}
	})
}

// requestsFor is a copy of what the service received for a name, without a
// browser's request for an icon.
func (s *service) requestsFor(host string) []linkRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return notFavicon(append([]linkRequest(nil), s.byHost[host]...))
}

// reusePage is the page of the first fixed name: it asks every name for who
// it is, one at a time first, then all at once, and writes the answers.
const reusePage = `<!doctype html><meta charset="utf-8"><title>reuse</title><pre id="out">pending</pre><script>
"use strict";
const Q = new URLSearchParams(location.search), names = [location.host, Q.get("a"), Q.get("b")];
const out = document.getElementById("out"), results = [];
async function get(n, i) {
  try {
    const x = await fetch("https://" + n + "/id?i=" + i, {cache: "no-store"});
    const j = await x.json();
    results.push({asked: n, host: j.host, status: x.status});
  } catch (e) { results.push({asked: n, error: String(e && e.message || e)}); }
}
(async () => {
  for (const n of names.slice(1)) await get(n, 0);
  await Promise.all([1, 2, 3].flatMap(i => names.map(n => get(n, i))));
  const protos = {};
  for (const e of performance.getEntriesByType("resource")) { protos[new URL(e.name).host] = e.nextHopProtocol; }
  out.textContent = "DONE " + JSON.stringify({results: results, protos: protos});
})();
</script>`

// wildCase is a wildcard world and the proxy its browsers go through, which
// lets the names in.
func startWildcardCase(t *testing.T, extra ...string) (*world, *proxy) {
	t.Helper()
	w := startWorldWith(t, quickConfirm, worldOptions{wildcard: true})
	allowed := append([]string{gateName, wildOpen, wildOpen2, wildSibling, wildLink}, extra...)
	return w, startProxy(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), allowed...)
}

// blue421s is the 421 answers in blue's log, one line each, and whether each
// gives the rule of a host that is not the handshake's name.
func blue421s(log string) (lines []string, allRule bool) {
	allRule = true
	for _, l := range strings.Split(log, "\n") {
		if !strings.Contains(l, "request answered by blue") || !strings.Contains(l, "status=421") {
			continue
		}
		lines = append(lines, l)
		if !strings.Contains(l, "host is not the handshake's name") {
			allRule = false
		}
	}
	return lines, allRule
}

// Proves SPEC §5: names under a wildcard share one certificate; a browser reaches each name's own service, never one name's content for another, and a request it makes for another name on a connection it holds is answered 421 by blue and made again on a fresh connection.
func TestBrowserWildcardReuse(t *testing.T) {
	chromium, firefox := findChromium(t), findFirefox(t)
	w, p := startWildcardCase(t)
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())
	fr := startFront(t, fmt.Sprintf("127.0.0.1:%d", tlsPort))
	resultRe := regexp.MustCompile(`(?s)<pre id="out">DONE (.*?)</pre>`)

	// A browser is run two ways: direct, connecting by itself to a port that
	// stands for 443, as on the internet, which lets it reuse a connection
	// for a second name; and through the gate's proxy, which opens a tunnel
	// for each name.
	run := func(name, mode, bin string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			began := time.Now()
			w.svc.reset()
			p.reset()
			fr.reset()
			was, _ := blue421s(w.blueLog.String())
			before := len(was)
			t.Cleanup(func() {
				t.Logf("%s took %s", name, time.Since(began).Round(time.Second))
				if t.Failed() {
					t.Logf("portal-blue log:\n%s", tail(w.blueLog.String(), 4000))
				}
			})
			port := proxyPort
			if mode == "direct" {
				port = "direct:" + fr.port()
			}
			b := start(t, bin, port)
			names := []string{wildOpen, wildOpen2, wildSibling}
			page := "https://" + wildOpen + "/reuse?" + url.Values{"a": {wildOpen2}, "b": {wildSibling}}.Encode()
			if err := b.Open(page); err != nil {
				t.Fatalf("open %s: %v", page, err)
			}
			var got string
			err := waitFor(step, "the page's result", func() bool {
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
				t.Fatal(err)
			}
			var r struct {
				Protos  map[string]string `json:"protos"`
				Results []struct {
					Asked  string `json:"asked"`
					Host   string `json:"host"`
					Status int    `json:"status"`
					Error  string `json:"error"`
				} `json:"results"`
			}
			if err := json.Unmarshal([]byte(got), &r); err != nil {
				t.Fatalf("result %q: %v", got, err)
			}
			// Each name answered as itself, to every request.
			if len(r.Results) != 2+3*len(names) {
				t.Errorf("the page got %d answers, want %d: %s", len(r.Results), 2+3*len(names), got)
			}
			for _, a := range r.Results {
				if a.Error != "" || a.Status != 200 || a.Host != a.Asked {
					t.Errorf("a request for %s got %+v: one name's content for another, or a failure", a.Asked, a)
				}
			}
			// The service received each request once, for its own name: the
			// ones refused with 421 never reached it, and their retries did.
			want := map[string]int{wildOpen: 3, wildOpen2: 4, wildSibling: 4}
			for _, n := range names {
				ids := 0
				for _, q := range w.svc.requestsFor(n) {
					switch q.Path {
					case "/id":
						ids++
					case "/reuse":
					default:
						t.Errorf("the service received %s for %s", q.Path, n)
					}
				}
				if ids != want[n] {
					t.Errorf("the service received %d /id requests for %s, want %d", ids, n, want[n])
				}
			}
			answers, allRule := blue421s(w.blueLog.String())
			after := len(answers)
			for _, l := range answers[before:] {
				t.Logf("%s: blue logged: %s", name, l)
			}
			if !allRule {
				t.Errorf("a 421 of blue's does not give the rule of a host that is not the handshake's name")
			}
			var connects map[string]int
			if mode == "direct" {
				connects = fr.report()
			} else {
				_, connects = p.report()
			}
			hosts := make([]string, 0, len(connects))
			for h := range connects {
				hosts = append(hosts, h)
			}
			sort.Strings(hosts)
			var cs []string
			for _, h := range hosts {
				cs = append(cs, fmt.Sprintf("%s x%d", strings.TrimSuffix(h, "."+wildBase), connects[h]))
			}
			t.Logf("%s: blue answered %d requests with 421; connections by server name: %s; protocols %v", name, after-before, strings.Join(cs, ", "), r.Protos)
			// A request made for another name on a connection the browser held
			// would be refused by blue and logged; each name's own tunnel
			// is where its requests go, so with no 421 the browser made them
			// on tunnels of their own.
			if after == before {
				for _, n := range names {
					if connects[n] == 0 {
						t.Errorf("no 421 was given, and the browser never opened a connection for %s: its requests went by another name's", n)
					}
				}
			}
		})
	}
	for _, mode := range []string{"direct", "proxied"} {
		run("chromium-"+mode, mode, chromium, startChromium)
		run("firefox-"+mode, mode, firefox, startFirefox)
	}
}

// Proves SPEC §6: with a visitor signed in to a fixed link name under a wildcard, a page on an open name under it, which has the same certificate, cannot use the visitor's session by fetch, form, WebSocket, frame, a link of its own or signing out.
func TestBrowserWildcardSibling(t *testing.T) {
	chromium, firefox := findChromium(t), findFirefox(t)
	w, p := startWildcardCase(t)
	fr := startFront(t, fmt.Sprintf("127.0.0.1:%d", tlsPort))
	// Through the gate's proxy, each name has a connection of its own; direct,
	// a browser may send a request for the link name on a connection it holds
	// for the sibling name.
	t.Run("proxied", func(t *testing.T) {
		siblingAttacks(t, siblingCase{w: w, p: p, link: wildLink, open: wildOpen, attacker: wildSibling}, chromium, firefox)
	})
	t.Run("direct", func(t *testing.T) {
		siblingAttacks(t, siblingCase{w: w, p: p, link: wildLink, open: wildOpen, attacker: wildSibling, port: "direct:" + fr.port()}, chromium, firefox)
		t.Logf("connections by server name over the run: %v, blue's 421s: %d", fr.report(), func() int { l, _ := blue421s(w.blueLog.String()); return len(l) }())
	})
}

// Proves SPEC §8 (rule 5): a name never provisioned under the wildcard and a deeper name are not served: the browser gets a connection failure and no page, and nothing reaches any service.
func TestBrowserWildcardClosed(t *testing.T) {
	chromium, firefox := findChromium(t), findFirefox(t)
	never := "bcdefghijkmnpq23." + wildBase
	w, p := startWildcardCase(t, never)
	deeper := "x." + wildSibling
	// The proxy lets the deeper name in too, so that red, not the proxy, closes it.
	p.allowed[deeper] = true
	_, proxyPort, _ := net.SplitHostPort(p.ln.Addr().String())

	run := func(name, bin string, start func(*testing.T, string, string) driven) {
		t.Run(name, func(t *testing.T) {
			began := time.Now()
			w.svc.reset()
			p.reset()
			t.Cleanup(func() {
				t.Logf("%s took %s", name, time.Since(began).Round(time.Second))
				if t.Failed() {
					t.Logf("portal-blue log:\n%s", tail(w.blueLog.String(), 4000))
				}
			})
			b := start(t, bin, proxyPort)
			for _, c := range []struct{ what, host string }{
				{"a name never provisioned under the wildcard", never},
				{"a deeper name", deeper},
			} {
				err := b.Open("https://" + c.host + "/")
				if err == nil {
					s, _ := b.Source()
					t.Errorf("%s: the browser showed a page: %q", c.what, tail(s, 300))
					continue
				}
				t.Logf("%s: the browser reported: %v", c.what, err)
			}
			// The browser is not simply unable to reach red: a name the grant
			// holds, asked in the same browser, is served.
			if err := b.Open("https://" + wildSibling + "/ping"); err != nil {
				t.Fatalf("the served name: %v", err)
			}
			if s, err := b.Source(); err != nil || !strings.Contains(s, "pong") {
				t.Errorf("the served name shows %q (%v)", tail(s, 300), err)
			}
			for _, h := range []string{never, deeper} {
				if n := len(w.svc.requestsFor(h)); n != 0 {
					t.Errorf("the service received %d requests for %s", n, h)
				}
			}
			if n := len(w.svc.linkRequests()); n != 0 {
				t.Errorf("the link name's service received %d requests", n)
			}
			_, connects := p.report()
			t.Logf("%s: the proxy was asked for tunnels to %v", name, connects)
			for _, h := range []string{never, deeper} {
				if connects[h] == 0 {
					t.Errorf("the browser never asked for a tunnel to %s: red did not close it", h)
				}
			}
		})
	}
	run("chromium", chromium, startChromium)
	run("firefox", firefox, startFirefox)
}
