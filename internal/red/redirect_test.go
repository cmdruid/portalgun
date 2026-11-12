package red

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

func TestRedirectLocation(t *testing.T) {
	long := "/" + strings.Repeat("a", 1999)
	cases := []struct {
		req  string // the request line and host, as sent
		want string // the location, a refusal word, or "parse" if Go's parser refuses it
	}{
		// Proves SPEC §11: a name under the zone is redirected to the same name and path over HTTPS.
		{"GET /a/b?c=d HTTP/1.1\r\nHost: app.example.test", "https://app.example.test/a/b?c=d"},
		// Proves SPEC §11: the host may carry port 80.
		{"GET / HTTP/1.1\r\nHost: app.example.test:80", "https://app.example.test/"},
		// Proves SPEC §11: a name several labels below the zone is redirected.
		{"GET / HTTP/1.1\r\nHost: a.w.example.test", "https://a.w.example.test/"},
		// Proves SPEC §5, §11: the host is taken with ASCII capitals lowered.
		{"GET / HTTP/1.1\r\nHost: APP.Example.TEST", "https://app.example.test/"},
		// Proves SPEC §11: the tunnel's name is redirected like any other.
		{"GET / HTTP/1.1\r\nHost: tunnel.example.test", "https://tunnel.example.test/"},
		// Proves SPEC §11: a port other than 80 is refused.
		{"GET / HTTP/1.1\r\nHost: app.example.test:443", refuseHost},
		// Proves SPEC §11: a port other than 80 is refused.
		{"GET / HTTP/1.1\r\nHost: app.example.test:8080", refuseHost},
		// Proves SPEC §11: an empty port is refused.
		{"GET / HTTP/1.1\r\nHost: app.example.test:", refuseHost},
		// Proves SPEC §11: port 80 given twice is refused.
		{"GET / HTTP/1.1\r\nHost: app.example.test:80:80", refuseHost},
		// Proves SPEC §11: a host that is only a port is refused.
		{"GET / HTTP/1.1\r\nHost: :80", refuseHost},
		// Proves SPEC §11: a request with no host is refused.
		{"GET / HTTP/1.0\r\nX: y", refuseHost},
		// Proves SPEC §11: the zone itself is not a name under it.
		{"GET / HTTP/1.1\r\nHost: example.test", refuseHost},
		// Proves SPEC §11: a name outside the zone is refused.
		{"GET / HTTP/1.1\r\nHost: app.example.org", refuseHost},
		// Proves SPEC §11: a name merely ending in the zone's text is outside it.
		{"GET / HTTP/1.1\r\nHost: badexample.test", refuseHost},
		// Proves SPEC §11: an IPv4 address is refused.
		{"GET / HTTP/1.1\r\nHost: 192.0.2.1", refuseHost},
		// Proves SPEC §11: an IPv6 address is refused.
		{"GET / HTTP/1.1\r\nHost: [2001:db8::1]", refuseHost},
		// Proves SPEC §11: a host with user information is refused.
		{"GET / HTTP/1.1\r\nHost: evil.test@app.example.test", refuseHost},
		// Proves SPEC §11: a name that is not valid is refused.
		{"GET / HTTP/1.1\r\nHost: app_x.example.test", refuseHost},
		// Proves SPEC §11: a path beginning "//" stays on the checked name.
		{"GET //evil.test/x HTTP/1.1\r\nHost: app.example.test", "https://app.example.test//evil.test/x"},
		// Proves SPEC §11: a path with "@" stays on the checked name.
		{"GET /@evil.test HTTP/1.1\r\nHost: app.example.test", "https://app.example.test/@evil.test"},
		// Proves SPEC §11: an absolute-form target naming another host is refused.
		{"GET http://evil.test/ HTTP/1.1\r\nHost: app.example.test", refuseHost},
		// Proves SPEC §11: an absolute-form target with user information names its real host.
		{"GET http://app.example.test@evil.test/ HTTP/1.1\r\nHost: app.example.test", refuseHost},
		// Proves SPEC §11: an absolute-form target naming a name under the zone is redirected there.
		{"GET http://app.example.test/x HTTP/1.1\r\nHost: web.example.test", "https://app.example.test/x"},
		// Proves SPEC §11: a target with no path is refused.
		{"GET http://app.example.test HTTP/1.1\r\nHost: app.example.test", refusePath},
		// Proves SPEC §11: a target that is not a path is refused.
		{"OPTIONS * HTTP/1.1\r\nHost: app.example.test", refusePath},
		// Proves SPEC §11: an encoded CR LF stays encoded in the path.
		{"GET /a%0d%0aSet-Cookie:x=1 HTTP/1.1\r\nHost: app.example.test", "https://app.example.test/a%0d%0aSet-Cookie:x=1"},
		// Proves SPEC §11: an encoded CR LF stays encoded in the query.
		{"GET /?a=%0D%0ALocation:x HTTP/1.1\r\nHost: app.example.test", "https://app.example.test/?a=%0D%0ALocation:x"},
		// Proves SPEC §11: a byte above 0x7E in the query is refused.
		{"GET /?a=\xff HTTP/1.1\r\nHost: app.example.test", refusePath},
		// Proves SPEC §11: a raw control byte in the target is refused.
		{"GET /a\x01b HTTP/1.1\r\nHost: app.example.test", "parse"},
		// Proves SPEC §11: a raw CR in the target is refused.
		{"GET /a\rb HTTP/1.1\r\nHost: app.example.test", "parse"},
		// Proves SPEC §11: a path and query of 2000 bytes are carried.
		{"GET " + long + " HTTP/1.1\r\nHost: app.example.test", "https://app.example.test" + long},
		// Proves SPEC §11: a path and query of more than 2000 bytes are refused.
		{"GET " + long + "?b HTTP/1.1\r\nHost: app.example.test", refuseLength},
	}
	zone := mustName(t, zone)
	for _, c := range cases {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(c.req + "\r\n\r\n")))
		if err != nil {
			if c.want != "parse" {
				t.Errorf("%q: parse: %v", c.req, err)
			}
			continue
		}
		loc, reason := redirectLocation(zone, r.Host, r.URL.EscapedPath(), r.URL.RawQuery)
		got := loc
		if reason != "" {
			got = reason
		}
		if got != c.want {
			t.Errorf("%q: %q, want %q", c.req, got, c.want)
		}
		if loc != "" && (!strings.HasPrefix(loc, "https://app.example.test/") &&
			!strings.HasPrefix(loc, "https://a.w.example.test/") &&
			!strings.HasPrefix(loc, "https://tunnel.example.test/") || !printable(loc)) {
			t.Errorf("%q: location %q", c.req, loc)
		}
	}
}

// redirectServer is ServeRedirect on a loopback listener.
type redirectServer struct {
	t    *testing.T
	addr string
	log  *syncBuffer
}

func startRedirect(t *testing.T, cfg RedirectConfig) *redirectServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rs := &redirectServer{t: t, addr: ln.Addr().String(), log: &syncBuffer{}}
	cfg.Zone = mustName(t, zone)
	cfg.Log = slog.New(slog.NewTextHandler(rs.log, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeRedirect(ctx, ln, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("ServeRedirect: %v", err)
			}
		case <-time.After(within):
			t.Error("ServeRedirect did not return")
		}
	})
	return rs
}

func (rs *redirectServer) dialFrom(ip string) net.Conn {
	rs.t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
	c, err := d.Dial("tcp", rs.addr)
	if err != nil {
		rs.t.Fatal(err)
	}
	rs.t.Cleanup(func() { c.Close() })
	return c
}

// exchange sends req on a new connection from 127.0.0.1 and returns all red
// answers before it closes the connection.
func (rs *redirectServer) exchange(req string) string {
	rs.t.Helper()
	return answer(rs.t, rs.dialFrom("127.0.0.1"), req)
}

// answer writes req to c and reads until red closes c, which it must.
func answer(t testing.TB, c net.Conn, req string) string {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(within))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("red did not close the connection")
	}
	return string(b)
}

const redirect308 = "HTTP/1.1 308 Permanent Redirect\r\nLocation: https://NAME/a?b=c\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

const redirect400 = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\nConnection: close\r\n\r\nbad request\n"

// redirect400v10 is the 400 to an HTTP/1.0 request, whose connection closes
// after the answer without saying so.
const redirect400v10 = "HTTP/1.0 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 12\r\n\r\nbad request\n"

// Proves SPEC §11: port 80 answers a name under the zone with a permanent
// redirect to HTTPS, an empty body and the connection closed.
func TestRedirectAnswer(t *testing.T) {
	rs := startRedirect(t, RedirectConfig{})
	got := rs.exchange("GET /a?b=c HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	if want := strings.ReplaceAll(redirect308, "NAME", "app.example.test"); got != want {
		t.Fatalf("answer %q, want %q", got, want)
	}
}

// Proves SPEC §11: port 80 answers every other request with a fixed 400, the
// connection closed, and logs a fixed word and nothing the client sent.
func TestRedirectRefusals(t *testing.T) {
	rs := startRedirect(t, RedirectConfig{})
	for _, req := range []string{
		// Proves SPEC §11: a request with no host gets the fixed 400.
		"GET /SECRET HTTP/1.0\r\n\r\n",
		// Proves SPEC §11: a name outside the zone gets the fixed 400.
		"GET /SECRET HTTP/1.1\r\nHost: secret.example.org\r\n\r\n",
		// Proves SPEC §11: an IP address gets the fixed 400.
		"GET /SECRET HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n",
		// Proves SPEC §11: another port gets the fixed 400.
		"GET /SECRET HTTP/1.1\r\nHost: app.example.test:8080\r\n\r\n",
		// Proves SPEC §11: an absolute-form target naming another host gets the fixed 400.
		"GET http://secret.example.org/SECRET HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
	} {
		want := redirect400
		if strings.Contains(req, "HTTP/1.0") {
			want = redirect400v10
		}
		if got := rs.exchange(req); got != want {
			t.Errorf("%q: answer %q", req, got)
		}
	}
	for _, req := range []string{
		// Proves SPEC §11: a raw CR LF meant for a header gets a 400 of Go's parser, fixed.
		"GET /a\r\nSet-Cookie: SECRET HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
		// Proves SPEC §11: a request with two hosts gets a 400 of Go's parser, fixed.
		"GET / HTTP/1.1\r\nHost: app.example.test\r\nHost: SECRET.example.test\r\n\r\n",
	} {
		if got := rs.exchange(req); !strings.HasPrefix(got, "HTTP/1.1 400 ") && !strings.HasPrefix(got, "HTTP/1.0 400 ") && got != "" || strings.Contains(got, "SECRET") {
			t.Errorf("%q: answer %q", req, got)
		}
	}
	waitLogOf(t, rs.log, "reason="+refuseHost)
	if strings.Contains(strings.ToLower(rs.log.String()), "secret") {
		t.Errorf("the log repeats what a client sent: %s", rs.log.String())
	}
}

// waitLogOf waits until log holds s.
func waitLogOf(t *testing.T, log *syncBuffer, s string) {
	t.Helper()
	testutil.Eventually(t, within, "the log line", func() bool { return strings.Contains(log.String(), s) })
}

// Proves SPEC §11: port 80 answers without reading a request's body.
func TestRedirectReadsNoBody(t *testing.T) {
	rs := startRedirect(t, RedirectConfig{})
	got := rs.exchange("POST /a?b=c HTTP/1.1\r\nHost: web.example.test\r\nContent-Length: 1000000000\r\n\r\npartial")
	if want := strings.ReplaceAll(redirect308, "NAME", "web.example.test"); got != want {
		t.Fatalf("answer %q, want %q", got, want)
	}
}

// Proves SPEC §11: request headers larger than 8 kB get no redirect: a fixed
// 400 or the connection closed.
func TestRedirectHeaderSize(t *testing.T) {
	rs := startRedirect(t, RedirectConfig{})
	pad := "X-Pad: " + strings.Repeat("p", 8<<10) + "\r\n"
	got := rs.exchange("GET / HTTP/1.1\r\nHost: app.example.test\r\n" + pad + "\r\n")
	if got != "" && !strings.HasPrefix(got, "HTTP/1.0 400 ") && !strings.HasPrefix(got, "HTTP/1.1 400 ") {
		t.Fatalf("answer %q", got)
	}
	// Just under the limit still works.
	pad = "X-Pad: " + strings.Repeat("p", 7<<10) + "\r\n"
	got = rs.exchange("GET /a?b=c HTTP/1.1\r\nHost: app.example.test\r\n" + pad + "\r\n")
	if want := strings.ReplaceAll(redirect308, "NAME", "app.example.test"); got != want {
		t.Fatalf("answer %q, want %q", got, want)
	}
}

// Proves SPEC §11: a request whose headers do not arrive in time gets no
// redirect: the connection is closed.
func TestRedirectHeaderTimeout(t *testing.T) {
	rs := startRedirect(t, RedirectConfig{HeaderTimeout: 200 * time.Millisecond})
	got := rs.exchange("GET / HTTP/1.1\r\nHost: app.example.test\r\n")
	if got != "" && !strings.HasPrefix(got, "HTTP/1.0 400 ") && !strings.HasPrefix(got, "HTTP/1.1 400 ") {
		t.Fatalf("answer %q", got)
	}
}

// Proves SPEC §11: port 80 keeps at most 200 connections open at once and 10
// from one source; one over is closed with nothing sent, and closing one
// frees its place.
func TestRedirectConnectionLimits(t *testing.T) {
	rs := startRedirect(t, RedirectConfig{MaxConns: 3, MaxPerSource: 2})
	a := rs.dialFrom("127.0.0.1")
	rs.dialFrom("127.0.0.1")
	// The server has accepted both once a third from the source is refused.
	expectRefused(t, rs.dialFrom("127.0.0.1"))
	waitLogOf(t, rs.log, "reason="+limitSource)
	rs.dialFrom("127.0.0.2")
	// Connections are accepted in the order they came: the one from .2 is
	// counted before the next is looked at.
	expectRefused(t, rs.dialFrom("127.0.0.3"))
	waitLogOf(t, rs.log, "reason="+limitTotal)
	_ = a.Close()
	want := strings.ReplaceAll(redirect308, "NAME", "app.example.test")
	deadline := time.Now().Add(within)
	for {
		got := answer(t, rs.dialFrom("127.0.0.1"), "GET /a?b=c HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
		if got == want {
			break
		}
		if got != "" || time.Now().After(deadline) {
			t.Fatalf("answer %q", got)
		}
	}
}
