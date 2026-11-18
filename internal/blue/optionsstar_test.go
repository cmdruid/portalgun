package blue

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/link"
)

// OPTIONS * is a request like any other: Go's server would answer it
// itself, before blue's handler, reading its body with no limit of time,
// outside blue's order of checks, its body rule and its log.

// optionsLimits are blue's limits set short, so that a request held open is
// seen to end by them.
func optionsLimits(c *Config) {
	c.HeaderLimit = time.Second
	c.IdleLimit = time.Second
	c.BodyWindow = time.Second
}

// optionsStar is an HTTP/1.1 OPTIONS * to host with the header lines given.
func optionsStar(host string, lines ...string) string {
	return raw1("OPTIONS", host, "*", "", lines...)
}

// Proves SPEC §6 ("Proposed for phase O"): OPTIONS * goes through blue's order of checks like any other request: on a restricted portal without a credential it gets the 401; with a valid key and no route it is forwarded as OPTIONS *; with a live session it is judged by the rule on requests other pages cause, then forwarded as OPTIONS *; with a route it gets the route's 404, a credential or not; on an open portal it is forwarded as OPTIONS *, or gets the route's 404 on a routed one; over HTTP/1.1 and HTTP/2.
func TestOptionsStarTakesTheOrderOfChecks(t *testing.T) {
	w := startKeys(t)
	sock := w.newKey(t, keySock, 0)
	port := w.newKey(t, linkKey, 0)
	routed := w.newKey(t, keyPort, 0)
	_, token := w.makeLink(t, linkKey, link.DefaultOptions())
	cookie := w.confirm(t, linkKey, token)
	const (
		refused   = iota // blue's 401
		forwarded        // the service saw OPTIONS *
		offRoute         // the route's 404
	)
	for _, tc := range []struct {
		what  string
		host  string
		svc   *linkService
		lines []string
		want  int
	}{
		{"restricted, no credential", keySock, w.sockSvc, nil, refused},
		{"restricted, a wrong key", linkKey, w.portSvc, []string{"Authorization: Bearer " + sock.Key}, refused},
		{"restricted, a valid key", keySock, w.sockSvc, []string{"Authorization: Bearer " + sock.Key}, forwarded},
		{"restricted, a valid key on a port", linkKey, w.portSvc, []string{"Authorization: Bearer " + port.Key}, forwarded},
		{"restricted, a session", linkKey, w.portSvc, []string{cookieLine(cookie), "Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: cors", "Origin: https://" + linkKey}, forwarded},
		{"restricted with a route, no credential", keyPort, w.portSvc, nil, refused},
		{"restricted with a route, a valid key", keyPort, w.portSvc, []string{"Authorization: Bearer " + routed.Key}, offRoute},
		{"open", keyOpen, w.openSvc, nil, forwarded},
		{"open with a route", openRouted, w.openSvc, nil, offRoute},
	} {
		for _, p := range protocols {
			t.Run(tc.what+", "+p.name, func(t *testing.T) {
				before := tc.svc.count()
				var code int
				var body string
				var h http.Header
				if p.h2 {
					c := w.h2To(t, tc.host)
					fields := [][2]string{{":method", "OPTIONS"}, {":scheme", "https"}, {":authority", tc.host}, {":path", "*"}}
					for _, l := range tc.lines {
						k, v, _ := cut(l)
						fields = append(fields, [2]string{k, v})
					}
					c.request(1, fields, nil)
					a := c.answer(1)
					code, _ = strconv.Atoi(a.status)
					body, h = a.body, a.header
				} else {
					resp, b := w.rawAnswer(t, tc.host, optionsStar(tc.host, tc.lines...), "OPTIONS")
					code, body, h = resp.StatusCode, b, resp.Header
				}
				seen := tc.svc.count() - before
				switch tc.want {
				case refused:
					wantKeyRefusal(t, tc.what, &http.Response{StatusCode: code, Header: h}, body)
					if seen != 0 {
						t.Fatal("forwarded")
					}
				case offRoute:
					if code != http.StatusNotFound || body != bodyNotFound || seen != 0 {
						t.Fatalf("%d %q, %d forwarded; want the route's 404", code, body, seen)
					}
				case forwarded:
					if code != http.StatusOK || body != "from the service" || seen != 1 {
						t.Fatalf("%d %q, %d forwarded; want the service's answer", code, body, seen)
					}
					if got := tc.svc.last(t); got.uri != "*" {
						t.Fatalf("the service saw %q; want *", got.uri)
					}
				}
			})
		}
	}
}

// cut splits a header line "Name: value" into a lower-case HTTP/2 field.
func cut(l string) (string, string, bool) {
	for i := 0; i+1 < len(l); i++ {
		if l[i] == ':' && l[i+1] == ' ' {
			name := []byte(l[:i])
			for j, c := range name {
				if 'A' <= c && c <= 'Z' {
					name[j] = c + 'a' - 'A'
				}
			}
			return string(name), l[i+2:], true
		}
	}
	return l, "", false
}

// Proves SPEC §6 ("Proposed for phase O"): a request that declares a body which never comes, OPTIONS * among them, is ended by blue's own limits: one blue answers itself (the 401 without a credential, its 404 under /.portalgun/) is answered at once and, over HTTP/1.1, its connection closed, never held by the server's reading of the body; one forwarded on an open portal has the service's answer and is ended by the slow-body rule; over HTTP/1.1 and HTTP/2.
func TestUnsentBodyIsEnded(t *testing.T) {
	w := startKeysWith(t, optionsLimits)
	// Within a few of the limits, far below the test's own deadline.
	const ended = 5 * time.Second
	for _, tc := range []struct {
		what   string
		host   string
		method string
		target string
		want   int
	}{
		{"OPTIONS *, restricted, no credential", keySock, "OPTIONS", "*", http.StatusUnauthorized},
		{"a POST, restricted, no credential", keySock, "POST", "/x", http.StatusUnauthorized},
		{"a GET of blue's own path, restricted", keySock, "GET", "/.portalgun/x", http.StatusNotFound},
		{"OPTIONS *, open", keyOpen, "OPTIONS", "*", http.StatusOK},
		{"a POST, open", keyOpen, "POST", "/x", http.StatusOK},
	} {
		// The largest body the server would read after the answer, and one
		// it would read before writing it.
		for _, declared := range []string{"262144", "1000"} {
			t.Run(tc.what+", "+declared+" bytes, HTTP/1.1", func(t *testing.T) {
				start := time.Now()
				rc := w.rawTo(t, tc.host)
				_ = rc.tc.SetDeadline(start.Add(ended))
				rc.write(raw1(tc.method, tc.host, tc.target, "", "Content-Length: "+declared))
				resp, _ := rc.response(tc.method)
				if resp.StatusCode != tc.want {
					t.Fatalf("%d; want %d", resp.StatusCode, tc.want)
				}
				rc.closed()
			})
			t.Run(tc.what+", "+declared+" bytes, HTTP/2", func(t *testing.T) {
				start := time.Now()
				c := w.h2To(t, tc.host)
				_ = c.tc.SetDeadline(start.Add(ended))
				c.requestOpen(1, [][2]string{{":method", tc.method}, {":scheme", "https"}, {":authority", tc.host}, {":path", tc.target}, {"content-length", declared}})
				a := c.answer(1)
				if a.status != strconv.Itoa(tc.want) {
					t.Fatalf("%q (reset %v); want %d", a.status, a.reset, tc.want)
				}
			})
		}
	}
}
