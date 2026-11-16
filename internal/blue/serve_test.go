package blue

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

func ctxWithin(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	t.Cleanup(cancel)
	return ctx
}

func okService(t *testing.T) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello from the service")
	}))
	t.Cleanup(s.Close)
	return s
}

// Proves SPEC §10 "Tunnel handshake": a statement that fails blue's check
// ends the tunnel before anything else is accepted; Run does not end, and
// tries again.
func TestRunRefusesBadStatement(t *testing.T) {
	f := startFixture(t, fixtureOpts{
		noTunnel: true,
		statement: func(f *fixture) []byte {
			return statementEnv(t, f.admin, "tunnel.other.test", f.redID.Public())
		},
		config: func(c *Config) { c.ReconnectMin, c.ReconnectMax = time.Millisecond, 5*time.Millisecond },
	})
	testutil.Eventually(t, within, "three attempts refused", func() bool { return f.blue.Status().Refused >= 3 })
	if r := f.blue.Status().LastRefusal; r == nil || r.What != "statement" || r.Reason != reason(errStatementTunnel) {
		t.Fatalf("last refusal %+v; want the statement's tunnel", r)
	}
	select {
	case err := <-f.done:
		t.Fatalf("Run returned %v", err)
	default:
	}
	if f.blue.Overview().TunnelUp {
		t.Fatal("a tunnel came up with a refused statement")
	}
	if got := f.blue.Serving(); len(got) != 0 {
		t.Fatalf("serving %v without a tunnel", got)
	}
}

// Proves SPEC §4: Run stops everything it started when its context ends,
// returns nil, and serves nothing afterwards.
func TestRunStops(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	svc := okService(t)
	f.sendGrant(static("app.example.test", grant.ModeOpen, servicePort(t, svc)))
	f.waitServing("app.example.test")
	f.cancel()
	select {
	case err := <-f.done:
		if err != nil {
			t.Fatalf("Run: %v; want nil", err)
		}
		f.done <- nil // for the fixture's cleanup
	case <-time.After(within):
		t.Fatal("Run did not return")
	}
	if got := f.blue.Serving(); len(got) != 0 {
		t.Fatalf("serving %v after Run returned", got)
	}
	testutil.Eventually(t, within, "red sees the tunnel closed", func() bool {
		select {
		case <-f.red.Done():
			return true
		default:
			return false
		}
	})
	if err := f.blue.Run(context.Background()); err == nil {
		t.Fatal("second Run accepted")
	}
}

// Proves SPEC §4: a grant that fails its check, arriving down the tunnel, is
// ignored and the grant in force stays.
func TestRefusedGrantThroughTunnel(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	svc := okService(t)
	f.sendGrant(static("app.example.test", grant.ModeOpen, servicePort(t, svc)))
	f.waitServing("app.example.test")
	bad := []func(){
		func() { // another signer
			f.sendEnvelope(grantFor(t, newAdmin(t), f.keys.Portal, 9, []grant.Entry{static("evil.example.test", grant.ModeOpen, 22)}, nil))
		},
		func() { // another machine's key
			f.sendEnvelope(grantFor(t, f.admin, newRedID(t).Public(), 9, []grant.Entry{static("evil.example.test", grant.ModeOpen, 22)}, nil))
		},
		func() { // another tunnel
			f.sendEnvelope(grantFor(t, f.admin, f.keys.Portal, 9, nil, func(g *grant.Grant) { g.Tunnel = "tunnel.other.test" }))
		},
	}
	for i, send := range bad {
		send()
		testutil.Eventually(t, within, "grant refused", func() bool { return f.blue.Status().Refused == uint64(i+1) })
		if !f.servingIs("app.example.test") {
			t.Fatalf("serving %v after a refused grant", f.blue.Serving())
		}
	}
	resp, err := f.client("app.example.test", false).Get("https://app.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestHandshakeGate(t *testing.T) {
	svc := okService(t)
	port := servicePort(t, svc)
	// The service runs in this test's account; the grant gives the fixed
	// names to the wildcard's account.
	f := startFixture(t, fixtureOpts{config: func(c *Config) { c.PeerOf = ownedPorts(map[int]uint32{port: 1100}) }})
	f.sendGrant(
		static("app.example.test", grant.ModeOpen, port),
		static("secret.example.test", grant.ModeLink, port),
		fixedEntry("grafana.hive.example.test", port),
		grant.Entry{Kind: grant.KindFixed, Name: "wiki.hive.example.test", Mode: grant.ModeLink, Port: port, Generation: 1},
	)
	f.waitServing("app.example.test", "grafana.hive.example.test", "secret.example.test", "wiki.hive.example.test")
	cases := []struct {
		name, sni string
		ok        bool
	}{
		// Proves SPEC §5: a static open name of the grant completes TLS.
		{"granted", "app.example.test", true},
		// Proves SPEC §5: a name that has not been provisioned is closed during the handshake.
		{"ungranted", "nope.example.test", false},
		// Proves SPEC §6: a static name whose mode is link completes TLS, on its own certificate.
		{"link", "secret.example.test", true},
		// Proves SPEC §5: a fixed name of mode open under the wildcard completes TLS, on the wildcard's certificate.
		{"fixed", "grafana.hive.example.test", true},
		// Proves SPEC §8: a fixed name of mode link under the wildcard completes TLS, on the wildcard's certificate.
		{"fixed link", "wiki.hive.example.test", true},
		// Proves SPEC §5: a server name holding a space is refused at the handshake.
		{"hostile", "app .example.test", false},
		// Proves SPEC §5: a server name holding an escape sequence is refused at the handshake.
		{"escape", "\x1b[2Japp.example.test", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tc, err := f.dialTLS(ctxWithin(t), c.sni)
			if c.ok {
				if err != nil {
					t.Fatalf("handshake: %v", err)
				}
				tc.Close()
				return
			}
			if err == nil {
				tc.Close()
				t.Fatal("handshake completed")
			}
			t.Logf("refused: %v", err)
			// Proves SPEC §11: a refused name gets nothing, not even an alert: blue closes the stream, as red does.
			if !isSilentRefusal(err) {
				t.Fatalf("handshake did not end in a silent close: %v", err)
			}
		})
	}
	// Proves SPEC §5: only HTTP/2 and HTTP/1.1 are offered to browsers.
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test", "h2", "http/1.1")
	if err != nil {
		t.Fatal(err)
	}
	if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("negotiated %q; want h2", p)
	}
	tc.Close()
	// Proves SPEC §5: a hello that asks for the challenge protocol when no
	// challenge is under way gets no certificate.
	if _, err := f.dialTLS(ctxWithin(t), "app.example.test", acmeTLS1); err == nil {
		t.Fatal("acme-tls/1 handshake completed with no challenge")
	}
}

// rawRequest sends one HTTP/1.1 request with the given Host on tc and reads
// the response.
func rawRequest(t *testing.T, tc *tls.Conn, br *bufio.Reader, host string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("GET", "https://app.example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Written by hand so that the host goes out exactly as given.
	if _, err := io.WriteString(tc, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func TestRequestRule(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	svc := okService(t)
	port := servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.ModeOpen, port), static("www.example.test", grant.ModeOpen, port))
	f.waitServing("app.example.test", "www.example.test")

	cases := []struct {
		name, host string
		code       int
	}{
		// Proves SPEC §5: a request whose host is the handshake's name is forwarded.
		{"same", "app.example.test", 200},
		// Proves SPEC §5: the host may carry :443.
		{"port 443", "app.example.test:443", 200},
		// Proves SPEC §5: names are compared after lowering ASCII letters.
		{"capitals", "APP.example.test", 200},
		// Proves SPEC §5: the host may carry no port but 443.
		{"port 8443", "app.example.test:8443", 421},
		// Proves SPEC §5: a host naming another entry than the handshake's is refused with 421, even one the grant serves.
		{"other served name", "www.example.test", 421},
		// Proves SPEC §5: a host that is not a valid name is refused with 421.
		{"trailing dot", "app.example.test.", 421},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
			if err != nil {
				t.Fatal(err)
			}
			defer tc.Close()
			code, body := rawRequest(t, tc, bufio.NewReader(tc), c.host)
			if code != c.code {
				t.Fatalf("status %d; want %d", code, c.code)
			}
			if code == 421 && body != bodyMisdirected {
				t.Fatalf("421 body %q; want the fixed body", body)
			}
		})
	}

	// Proves SPEC §5: over HTTP/2 the authority is the request's host, and
	// one naming another entry is refused with 421.
	c := f.client("app.example.test", true)
	req, _ := http.NewRequest("GET", "https://www.example.test/", nil)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.StatusCode != 421 {
		t.Fatalf("HTTP/%d status %d; want HTTP/2 421", resp.ProtoMajor, resp.StatusCode)
	}
}

// Proves SPEC §5: the grant in force at the time of the request decides; a
// connection opened for a name that a new grant removes is closed, and a
// request on it reaches nothing.
func TestRequestAfterNameRemoved(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	svc := okService(t)
	port := servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.ModeOpen, port), static("www.example.test", grant.ModeOpen, port))
	f.waitServing("app.example.test", "www.example.test")
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	br := bufio.NewReader(tc)
	if code, _ := rawRequest(t, tc, br, "app.example.test"); code != 200 {
		t.Fatalf("status %d before the new grant", code)
	}
	f.sendGrant(static("www.example.test", grant.ModeOpen, port))
	f.waitServing("www.example.test")
	_ = tc.SetDeadline(time.Now().Add(within))
	if _, err := io.WriteString(tc, "GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n"); err == nil {
		if res, err := http.ReadResponse(br, nil); err == nil {
			t.Fatalf("status %d after the name was removed; want the connection closed", res.StatusCode)
		} else if isTimeout(err) {
			t.Fatal("the connection was not closed")
		}
	}
}

// Proves SPEC §5: a request is forwarded to 127.0.0.1 at the entry's port by
// plain HTTP, with method, path, query, body and host unchanged.
func TestForwarding(t *testing.T) {
	type seen struct {
		method, uri, host, body, proto string
		remote                         string
	}
	got := make(chan seen, 1)
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.Method, r.RequestURI, r.Host, string(b), r.Proto, r.RemoteAddr}
		w.Header().Set("X-Service", "yes")
		w.WriteHeader(201)
		io.WriteString(w, "created")
	}))
	defer svc.Close()
	f := startFixture(t, fixtureOpts{})
	f.sendGrant(static("app.example.test", grant.ModeOpen, servicePort(t, svc)))
	f.waitServing("app.example.test")

	for _, h2 := range []bool{false, true} {
		t.Run("h2="+strconv.FormatBool(h2), func(t *testing.T) {
			req, _ := http.NewRequest("PUT", "https://app.example.test/a/b%20c?x=1&y=two", strings.NewReader("the body"))
			resp, err := f.client("app.example.test", h2).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 201 || string(b) != "created" || resp.Header.Get("X-Service") != "yes" {
				t.Fatalf("response %d %q", resp.StatusCode, b)
			}
			s := <-got
			if s.method != "PUT" || s.uri != "/a/b%20c?x=1&y=two" || s.host != "app.example.test" || s.body != "the body" {
				t.Fatalf("service saw %+v", s)
			}
			if s.proto != "HTTP/1.1" || !strings.HasPrefix(s.remote, "127.0.0.1:") {
				t.Fatalf("service saw %s from %s; want HTTP/1.1 from 127.0.0.1", s.proto, s.remote)
			}
		})
	}
}

// Proves SPEC §5: no response buffering; a response streams as the service
// writes it.
func TestForwardingStreams(t *testing.T) {
	release := make(chan struct{})
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first;")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, "second")
	}))
	defer svc.Close()
	defer close(release)
	f := startFixture(t, fixtureOpts{})
	f.sendGrant(static("app.example.test", grant.ModeOpen, servicePort(t, svc)))
	f.waitServing("app.example.test")

	resp, err := f.client("app.example.test", true).Get("https://app.example.test/stream")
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
}

// Proves SPEC §5: if the service cannot be reached blue answers 502, with a
// fixed body that holds nothing of the error.
func TestForwardingServiceDown(t *testing.T) {
	f := startFixture(t, fixtureOpts{})
	f.sendGrant(static("app.example.test", grant.ModeOpen, deadPort(t)))
	f.waitServing("app.example.test")
	resp, err := f.client("app.example.test", false).Get("https://app.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 502 || string(b) != bodyBadGateway {
		t.Fatalf("status %d body %q; want 502 with the fixed body", resp.StatusCode, b)
	}
}
