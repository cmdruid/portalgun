package blue

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// In these tests (SPEC §6, "Proposed for phase O") k.example.test is a
// restricted portal without a route whose destination is the socket "svc" in
// a directory the test made (testSockets), owned by this test's account
// ("pblue", not blue's own); kp.example.test a restricted portal on a port
// with a route; lk.example.test a restricted portal on the same port without
// a route; ko.example.test an open portal on another port (an open portal
// never shares a destination with a restricted one) without a route, and
// or.example.test one on that port with a route.
const (
	keySock      = "k.example.test"
	keyPort      = "kp.example.test"
	linkKey      = "lk.example.test"
	keyOpen      = "ko.example.test"
	openRouted   = "or.example.test"
	sockRoute    = "/v1/hook"
	portRoute    = "/v1/{x}"
	routeMaxBody = 64
)

// keyWorld is a blue serving the names above.
type keyWorld struct {
	*fixture
	socks            *testSockets
	sockSvc, portSvc *linkService
	port             int
	// openSvc is the open portals' service, on openPort.
	openSvc  *linkService
	openPort int
	// morePorts are other ports whose services are svc's, set before blue
	// is started.
	morePorts []int
}

// keyedEntry is a static entry of access with a route of GET and POST up to
// routeMaxBody bytes at path, to port or socket.
func keyedEntry(name string, access grant.Access, port int, socket string, path string) grant.Entry {
	return grant.Entry{
		Kind: grant.KindStatic, Name: name, Access: access, Port: port, Socket: socket,
		Route: &grant.Route{Path: path, Methods: []string{"GET", "POST"}, MaxBody: routeMaxBody},
	}
}

// entries are the world's grant entries.
func (w *keyWorld) entries() []grant.Entry {
	return []grant.Entry{
		{Kind: grant.KindStatic, Name: keySock, Access: grant.AccessRestricted, Socket: w.socks.path("svc")},
		keyedEntry(keyPort, grant.AccessRestricted, w.port, "", portRoute),
		static(linkKey, grant.AccessRestricted, w.port),
		static(keyOpen, grant.AccessOpen, w.openPort),
		keyedEntry(openRouted, grant.AccessOpen, w.openPort, "", sockRoute),
	}
}

func startKeys(t *testing.T) *keyWorld {
	t.Helper()
	w := newKeyWorld(t)
	w.fixture = startFixture(t, fixtureOpts{config: w.config})
	w.sendGrant(w.entries()...)
	w.waitServing(keySock, keyOpen, keyPort, linkKey, openRouted)
	return w
}

// newKeyWorld makes the world's services, the socket's and the port's, and
// no blue: the caller starts one (or several, one after the other, on the
// same state) with the configuration w.config.
func newKeyWorld(t *testing.T) *keyWorld {
	t.Helper()
	w := &keyWorld{socks: newTestSockets(t), sockSvc: &linkService{}, portSvc: &linkService{}, openSvc: &linkService{}}
	ln := w.socks.listen(t, "svc", 0o660)
	// Every service sees every request blue forwards, OPTIONS * included,
	// which Go's server would otherwise answer itself.
	srv := &http.Server{Handler: w.sockSvc, DisableGeneralOptionsHandler: true}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })
	w.port = servicePort(t, everyRequestServer(t, w.portSvc))
	w.openPort = servicePort(t, everyRequestServer(t, w.openSvc))
	return w
}

// everyRequestServer is a started test server running h for every request,
// OPTIONS * included.
func everyRequestServer(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.Config.DisableGeneralOptionsHandler = true
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// config is the world's configuration of blue.
func (w *keyWorld) config(c *Config) {
	w.socks.config(c)
	c.ReportSoon = 10 * time.Millisecond
}

// newKey makes a key for host as `key generate` does (portalgun makes it),
// and lists it in a new grant.
func (w *keyWorld) newKey(t *testing.T, host string, ttl time.Duration) keyMade {
	t.Helper()
	m := w.makeKey(t, host, ttl)
	if !key.ValidKey(m.Key) || len(m.Key) != 43 || !hex32.MatchString(m.ID) {
		t.Fatalf("a key of the wrong form: %d characters, identifier %q", len(m.Key), m.ID)
	}
	return m
}

// bearerHeader is the header of a request that carries tok as a bearer
// token.
func bearerHeader(tok string) http.Header {
	return http.Header{"Authorization": {"Bearer " + tok}}
}

// keyStatus sends a GET of path to host with key as a bearer token, on a
// connection of its own, and returns the answer.
func (w *keyWorld) keyStatus(t *testing.T, host, key, path string) (*http.Response, string) {
	t.Helper()
	return w.rawAnswer(t, host, raw1("GET", host, path, "", "Authorization: Bearer "+key), "GET")
}

// rawAnswer sends one HTTP/1.1 request written out to host and returns the
// answer.
func (w *keyWorld) rawAnswer(t *testing.T, host, req, method string) (*http.Response, string) {
	t.Helper()
	rc := w.rawTo(t, host)
	rc.write(req)
	return rc.response(method)
}

// sawNothingOf fails the test if anything a service received holds text.
func sawNothingOf(t *testing.T, svc *linkService, text string) {
	t.Helper()
	svc.mu.Lock()
	defer svc.mu.Unlock()
	for _, s := range svc.seen {
		if strings.Contains(s.uri, text) || strings.Contains(s.host, text) {
			t.Fatalf("the service received it in its request line or host")
		}
		for k, v := range s.header {
			if strings.Contains(k, text) || strings.Contains(strings.Join(v, "\n"), text) {
				t.Fatalf("the service received it in %s", k)
			}
		}
	}
}

// wantKeyRefusal checks blue's one refusal on a restricted portal of a
// request with no valid key and no live session (SPEC §6, "Proposed for
// phase O", O-4): 401, X-Portalgun-Answer: session-required, the page for no
// session, WWW-Authenticate: Bearer and no other scheme, blue's own headers,
// no cookie set.
func wantKeyRefusal(t *testing.T, what string, resp *http.Response, body string) {
	t.Helper()
	if resp.StatusCode != http.StatusUnauthorized || body != wantNoSession {
		t.Fatalf("%s: %d %q; want blue's 401", what, resp.StatusCode, body)
	}
	if v := resp.Header.Values("WWW-Authenticate"); !slices.Equal(v, []string{"Bearer"}) {
		t.Fatalf("%s: WWW-Authenticate %q", what, v)
	}
	if v := resp.Header.Values(headerAnswer); !slices.Equal(v, []string{"session-required"}) {
		t.Fatalf("%s: X-Portalgun-Answer %q", what, v)
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("%s: the refusal's headers %v", what, resp.Header)
	}
}

// sessionLast is when blue last saw the session whose cookie is cookie on
// host, as its store holds it at now.
func (w *keyWorld) sessionLast(t *testing.T, host, cookie string) time.Time {
	t.Helper()
	p := w.blue.impl
	p.lmu.Lock()
	defer p.lmu.Unlock()
	s, ok := p.links.Lookup(mustName(t, host), cookie, p.timeNow())
	if !ok {
		t.Fatal("the session is not live")
	}
	return s.Last
}

// Proves SPEC §6 ("Proposed for phase O"): on a restricted portal blue
// judges in the order of O-2 and O-4. (1) A path under /.portalgun/ is
// blue's own whatever Authorization holds, after the rule on requests other
// pages cause. (2) A valid bearer token is forwarded, and that rule does not
// apply to it: a cross-site, framed or Origin-less POST with one passes.
// (3) A live session is judged by that rule, then forwarded. (4) Anything
// else gets the 401 with WWW-Authenticate: Bearer whatever its fetch marks,
// a CORS preflight and a program's POST with a wrong, malformed or
// other-scheme token included (401, not 403); a malformed or unlisted token
// beside a live session is no credential, and the session forwards the
// request with Authorization as it came; with both a valid token and a
// session the token wins: X-Portalgun-Key alone, no link header, blue's
// cookie removed, the session untouched. The service never sees a request
// blue answers.
func TestOrderOfChecks(t *testing.T) {
	w := startKeys(t)
	generated := w.newKey(t, linkKey, 0)
	m, token := w.makeLink(t, linkKey, link.DefaultOptions())
	cookie := w.confirm(t, linkKey, token)
	wrong := strings.Repeat("w", 40)
	own := "Origin: https://" + linkKey
	cross := []string{"Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty", "Origin: " + sibling}
	framed := []string{"Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: iframe"}
	auth := func(tok string) string { return "Authorization: Bearer " + tok }
	type outcome int
	const (
		ownAnswer outcome = iota // blue's own 404 on /.portalgun/
		otherPage                // the 403 of the rule on requests other pages cause
		byKey                    // forwarded by the key
		bySession                // forwarded by the session
		refused                  // the 401
	)
	for _, tc := range []struct {
		what   string
		method string
		path   string
		lines  []string
		want   outcome
		// passAuth, for a request forwarded by the session: the
		// Authorization lines the service must see.
		passAuth []string
	}{
		// Proves SPEC §6 ("Proposed for phase O"): step 1, /.portalgun/ is blue's own whatever Authorization holds.
		{"own path with a valid token", "GET", "/.portalgun/other", []string{auth(generated.Key)}, ownAnswer, nil},
		// Proves SPEC §6 ("Proposed for phase O"): step 1, the rule on requests other pages cause applies on /.portalgun/ even with a valid token.
		{"own path, cross-site, with a valid token", "POST", "/.portalgun/logout", append([]string{auth(generated.Key)}, cross...), otherPage, nil},
		// Proves SPEC §6 ("Proposed for phase O"): step 2, a valid token is forwarded and the rule on requests other pages cause does not apply to it.
		{"a valid token on a cross-site request", "POST", "/api", append([]string{auth(generated.Key), "Content-Length: 0"}, cross...), byKey, nil},
		{"a valid token on a framed request", "GET", "/api", append([]string{auth(generated.Key)}, framed...), byKey, nil},
		{"a program's POST with a valid token", "POST", "/api", []string{auth(generated.Key), "Content-Length: 0"}, byKey, nil},
		// Proves SPEC §6 ("Proposed for phase O"): the scheme is Bearer in any letter case, then one or more spaces (O-3).
		{"bearer in lower case, two spaces", "GET", "/api", []string{"Authorization: bearer  " + generated.Key}, byKey, nil},
		// Proves SPEC §6 ("Proposed for phase O"): step 3, a live session is forwarded.
		{"a session", "GET", "/page", []string{cookieLine(cookie)}, bySession, nil},
		// Proves SPEC §6 ("Proposed for phase O"): step 3, a live session is judged by the rule on requests other pages cause.
		{"a session on a cross-site POST", "POST", "/page", append([]string{cookieLine(cookie), "Content-Length: 0"}, cross...), otherPage, nil},
		// Proves SPEC §6 ("Proposed for phase O"): a valid token and a session: the token wins.
		{"a valid token and a session", "GET", "/api", []string{auth(generated.Key), cookieLine(cookie)}, byKey, nil},
		// Proves SPEC §6 ("Proposed for phase O"): an unlisted token beside a session is no credential; the session forwards Authorization as it came.
		{"a session with an unlisted token", "GET", "/page", []string{auth(wrong), cookieLine(cookie)}, bySession, []string{"Bearer " + wrong}},
		// Proves SPEC §6 ("Proposed for phase O"): two Authorization lines are no key; the session forwards both as they came.
		{"a session with two Authorization lines", "GET", "/page", []string{auth(generated.Key), auth(generated.Key), cookieLine(cookie)}, bySession, []string{"Bearer " + generated.Key, "Bearer " + generated.Key}},
		// Proves SPEC §6 ("Proposed for phase O"): another scheme is no key; the session forwards it as it came.
		{"a session with Basic", "GET", "/page", []string{"Authorization: Basic dTpw", cookieLine(cookie)}, bySession, []string{"Basic dTpw"}},
		// Proves SPEC §6 ("Proposed for phase O"): step 4, no credential gets the 401.
		{"nothing", "GET", "/page", nil, refused, nil},
		// Proves SPEC §6 ("Proposed for phase O"): step 4, whatever the fetch marks.
		{"nothing, cross-site", "POST", "/page", append([]string{"Content-Length: 0"}, cross...), refused, nil},
		// Proves SPEC §6 ("Proposed for phase O"): a program's POST with a wrong token gets the 401, not a 403.
		{"a program's POST with a wrong token", "POST", "/api", []string{auth(wrong), "Content-Length: 0"}, refused, nil},
		{"a program's POST with a wrong token and its own Origin", "POST", "/api", []string{auth(wrong), own, "Content-Length: 0"}, refused, nil},
		// Proves SPEC §6 ("Proposed for phase O"): a CORS preflight carries no credential and gets the 401.
		{"a preflight", "OPTIONS", "/api", []string{"Origin: " + sibling, "Access-Control-Request-Method: POST", "Access-Control-Request-Headers: authorization",
			"Sec-Fetch-Site: cross-site", "Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty"}, refused, nil},
		// Proves SPEC §6 ("Proposed for phase O"): malformed tokens are no key (O-3).
		{"two Authorization lines", "GET", "/api", []string{auth(generated.Key), auth(generated.Key)}, refused, nil},
		{"Basic", "GET", "/api", []string{"Authorization: Basic " + generated.Key}, refused, nil},
		{"a tab after the scheme", "GET", "/api", []string{"Authorization: Bearer\t" + generated.Key}, refused, nil},
		{"something after the token", "GET", "/api", []string{"Authorization: Bearer " + generated.Key + " x"}, refused, nil},
		{"no space", "GET", "/api", []string{"Authorization: Bearer" + generated.Key}, refused, nil},
		{"a token too short", "GET", "/api", []string{auth(generated.Key[:31])}, refused, nil},
		{"the scheme alone", "GET", "/api", []string{"Authorization: Bearer"}, refused, nil},
		{"an empty Authorization", "GET", "/api", []string{"Authorization:"}, refused, nil},
		// Proves SPEC §6 ("Proposed for phase O"): a link's token is no key.
		{"a link's token as a bearer token", "GET", "/api", []string{auth(token)}, refused, nil},
		// Proves SPEC §6 ("Proposed for phase O"): a path that used to carry a key is a path, refused without a credential.
		{"the old key in the path", "GET", "/" + generated.Key + "/api", nil, refused, nil},
	} {
		t.Run(tc.what, func(t *testing.T) {
			// The session's last use, two seconds back by blue's clock.
			w.clock.Advance(2 * time.Second)
			lastBefore := w.sessionLast(t, linkKey, cookie)
			before := w.portSvc.count()
			resp, body := w.rawAnswer(t, linkKey, raw1(tc.method, linkKey, tc.path, "", tc.lines...), tc.method)
			forwarded := w.portSvc.count() - before
			switch tc.want {
			case ownAnswer:
				if resp.StatusCode != http.StatusNotFound || body != bodyNotFound || forwarded != 0 {
					t.Fatalf("%d %q, %d forwarded", resp.StatusCode, body, forwarded)
				}
				wantOwn(t, resp.Header, false)
			case otherPage:
				wantOtherPage(t, resp, body, strings.HasPrefix(tc.path, link.Prefix))
				if forwarded != 0 {
					t.Fatal("forwarded")
				}
			case refused:
				wantKeyRefusal(t, tc.what, resp, body)
				if forwarded != 0 {
					t.Fatal("forwarded")
				}
			case byKey, bySession:
				if resp.StatusCode != http.StatusOK || body != "from the service" || forwarded != 1 {
					t.Fatalf("%d %q, %d forwarded", resp.StatusCode, body, forwarded)
				}
				got := w.portSvc.last(t)
				if c := strings.Join(got.header.Values("Cookie"), ";"); strings.Contains(c, cookie) {
					t.Fatal("the service saw blue's cookie")
				}
				if tc.want == byKey {
					// Proves SPEC §6 ("Proposed for phase O"): a key's request carries X-Portalgun-Key alone of blue's headers; a generated key's Authorization is removed.
					if got.header.Get(headerKey) != generated.ID {
						t.Fatalf("X-Portalgun-Key %q", got.header.Values(headerKey))
					}
					for _, h := range []string{headerLink, headerSession, headerPayload, "Authorization"} {
						if v, ok := got.header[http.CanonicalHeaderKey(h)]; ok {
							t.Fatalf("the key's request carries %s %q", h, v)
						}
					}
					// Proves SPEC §6 ("Proposed for phase O"): when the token wins, the session is left untouched.
					if last := w.sessionLast(t, linkKey, cookie); !last.Equal(lastBefore) {
						t.Fatalf("the session was touched: %v, before %v", last, lastBefore)
					}
					return
				}
				if got.header.Get(headerLink) != m.ID || got.header.Get(headerSession) == "" {
					t.Fatalf("the session's headers %v", got.header)
				}
				if _, ok := got.header[headerKey]; ok {
					t.Fatal("a session's request carries X-Portalgun-Key")
				}
				if v := got.header.Values("Authorization"); !slices.Equal(v, tc.passAuth) {
					t.Fatalf("Authorization %q; want %q as it came", v, tc.passAuth)
				}
			}
		})
	}
	noKeyLogged(t, w.log, generated.Key, wrong, token, cookie, "/api", "Bearer", "Basic")
}

// Proves SPEC §6 ("Proposed for phase O"): what the service receives (O-6),
// over HTTP/1.1 and HTTP/2, to a socket and to a port: for a key the
// application made (`key add`) Authorization passes untouched; for a key
// portalgun generated (`key generate`) it is removed; for both blue sets
// X-Portalgun-Key to the identifier, after removing what the client sent, and
// no X-Portalgun-Payload, X-Portalgun-Link or X-Portalgun-Session; Referer
// passes; without a route, any path and query pass as they came. The answer
// gains nothing (no Referrer-Policy, no sandbox) and loses only what blue
// alone may send. The generated key reaches the service nowhere, and blue's
// log holds no key.
func TestKeyForwardingByMaker(t *testing.T) {
	for _, proto := range protocols {
		t.Run(proto.name, func(t *testing.T) {
			w := startKeys(t)
			appToken := "app-token." + strings.Repeat("Z9", 20)
			added := w.addKey(t, keySock, appToken, 0)
			generated := w.newKey(t, keySock, 0)
			forged := http.Header{
				"Referer":             {"https://" + keySock + "/from"},
				"X-Portalgun-Key":     {"forged"},
				"X-Portalgun-Payload": {"forged"},
				"X-Portalgun-Link":    {"forged"},
				"X-Portalgun-Session": {"forged"},
			}
			for _, tc := range []struct {
				what, tok, id string
				passes        bool
			}{
				{"added", appToken, added.ID, true},
				{"generated", generated.Key, generated.ID, false},
			} {
				h := forged.Clone()
				h.Set("Authorization", "Bearer "+tc.tok)
				resp, body := get(t, w.client(keySock, proto.h2), "https://"+keySock+"/any/path%2Fhere?q=1&x", h)
				if resp.StatusCode != http.StatusOK || body != "from the service" {
					t.Fatalf("%s: %d %q", tc.what, resp.StatusCode, body)
				}
				for _, hd := range []string{"Referrer-Policy", "Content-Security-Policy", "X-Content-Type-Options"} {
					if v, ok := resp.Header[hd]; ok {
						t.Fatalf("%s: the answer gained %s %q", tc.what, hd, v)
					}
				}
				got := w.sockSvc.last(t)
				if got.uri != "/any/path%2Fhere?q=1&x" || got.host != keySock {
					t.Fatalf("%s: the service saw %q for %q", tc.what, got.uri, got.host)
				}
				// Proves SPEC §6 ("Proposed for phase O"): X-Portalgun-Key is the identifier, set by blue alone.
				if v := got.header.Values(headerKey); !slices.Equal(v, []string{tc.id}) {
					t.Fatalf("%s: X-Portalgun-Key %q", tc.what, v)
				}
				for _, hd := range []string{headerPayload, headerLink, headerSession} {
					if v, ok := got.header[http.CanonicalHeaderKey(hd)]; ok {
						t.Fatalf("%s: the service saw %s %q", tc.what, hd, v)
					}
				}
				// Proves SPEC §6 ("Proposed for phase O"): Referer is no longer removed from a key's request.
				if got.header.Get("Referer") != "https://"+keySock+"/from" {
					t.Fatalf("%s: Referer %q", tc.what, got.header.Values("Referer"))
				}
				// Proves SPEC §6 ("Proposed for phase O"): Authorization passes for a key the application made, and is removed for one portalgun generated.
				want := []string(nil)
				if tc.passes {
					want = []string{"Bearer " + tc.tok}
				}
				if v := got.header.Values("Authorization"); !slices.Equal(v, want) {
					t.Fatalf("%s: Authorization %q; want %q", tc.what, v, want)
				}
			}
			sawNothingOf(t, w.sockSvc, generated.Key)
			sawNothingOf(t, w.sockSvc, "forged")
			// The same on a port.
			resp, _ := get(t, w.client(keySock, proto.h2), "https://"+keySock+"/", bearerHeader(appToken))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("again: %d", resp.StatusCode)
			}
			portToken := "port-token." + strings.Repeat("Y8", 20)
			portAdded := w.addKey(t, linkKey, portToken, 0)
			portGenerated := w.newKey(t, linkKey, 0)
			for _, tc := range []struct {
				tok, id string
				want    []string
			}{{portToken, portAdded.ID, []string{"Bearer " + portToken}}, {portGenerated.Key, portGenerated.ID, nil}} {
				if resp, _ := get(t, w.client(linkKey, proto.h2), "https://"+linkKey+"/p", bearerHeader(tc.tok)); resp.StatusCode != http.StatusOK {
					t.Fatalf("on a port: %d", resp.StatusCode)
				}
				got := w.portSvc.last(t)
				if got.header.Get(headerKey) != tc.id || !slices.Equal(got.header.Values("Authorization"), tc.want) {
					t.Fatalf("on a port: %v", got.header)
				}
			}
			noKeyLogged(t, w.log, appToken, generated.Key, portToken, portGenerated.Key, "/any/", "q=1")
		})
	}
}

// addKey lists tok, a key the application made, for host as `key add`
// does, living ttl (0 for no expiry), and waits until blue has taken it up.
func (w *keyWorld) addKey(t *testing.T, host, tok string, ttl time.Duration) keyMade {
	t.Helper()
	return w.listKey(t, host, tok, false, ttl)
}

// Proves SPEC §6 ("Proposed for phase O"): a token is valid only when it is
// listed under the name asked for, not expired by blue's time, and blue's
// time is before the grant's credentials_until: a key of another portal, an
// expired key, one past the window and one the grant no longer lists each
// get the 401, the service never contacted.
func TestKeyValidOnlyWhileListed(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, linkKey, 0)
	other := w.newKey(t, keySock, 0)
	short := w.newKey(t, linkKey, time.Minute)
	ok := func(what, tok string) {
		t.Helper()
		if resp, body := w.keyStatus(t, linkKey, tok, "/p"); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %q", what, resp.StatusCode, body)
		}
	}
	refusedNow := func(what, tok string) {
		t.Helper()
		before := w.portSvc.count()
		resp, body := w.keyStatus(t, linkKey, tok, "/p")
		wantKeyRefusal(t, what, resp, body)
		if w.portSvc.count() != before {
			t.Fatalf("%s: the service was contacted", what)
		}
	}
	ok("a listed key", k.Key)
	// Proves SPEC §6 ("Proposed for phase O"): a key of another portal is no key.
	refusedNow("a key of another portal", other.Key)
	ok("a key before its expiry", short.Key)
	// Proves SPEC §6 ("Proposed for phase O"): a key past its expiry is no key.
	w.clock.Advance(time.Minute + time.Second)
	refusedNow("an expired key", short.Key)
	ok("a key without an expiry", k.Key)
	// Proves SPEC §6 ("Proposed for phase O"): a key past the grant's credentials_until is no key.
	now := w.blueTime().Unix()
	w.creds.mu.Lock()
	es := append([]grant.Entry(nil), w.creds.entries...)
	w.creds.mu.Unlock()
	w.sendAccepted(t, es, func(g *grant.Grant) { g.CredentialsUntil = now + 1 })
	w.clock.Advance(2 * time.Second)
	refusedNow("past the window", k.Key)
	w.resend()
	ok("a new window", k.Key)
	// Proves SPEC §6 ("Proposed for phase O"): a key the grant no longer lists is no key.
	w.dropKey(linkKey, k.ID)
	refusedNow("removed from the grant", k.Key)
	noKeyLogged(t, w.log, k.Key, other.Key, short.Key)
}

// Proves SPEC §6 ("Proposed for phase O"): the route is judged after the
// credential (O-10): on a routed restricted portal a request without a
// credential gets the 401 for every path, on the route and off it, in any
// method; with a valid key the route binds it as built: the path byte for
// byte, forwarded as compared, with the raw query; another path, an escaped
// spelling, the absolute form, another method or an upgrade get 404; an
// undeclared length 411 and a body over the largest 413, before a byte of
// the body is read and with no 100 Continue; blue's own headers on each;
// the override headers removed. A link's visitor is bound the same.
func TestRouteAfterCredential(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, keyPort, 0)
	_, token := w.makeLink(t, keyPort, link.DefaultOptions())
	cookie := w.confirm(t, keyPort, token)
	auth := "Authorization: Bearer " + k.Key
	expect := func(method, target string, more ...string) string {
		return raw1(method, keyPort, target, "", append([]string{auth, "Expect: 100-continue"}, more...)...)
	}
	for _, tc := range []struct {
		what, req, method string
		code              int
		body              string
	}{
		// Proves SPEC §6 ("Proposed for phase O"): without a credential, the 401 on the route and off it.
		{"no credential on the route", raw1("GET", keyPort, portRoute, ""), "GET", 401, wantNoSession},
		{"no credential off the route", raw1("GET", keyPort, "/other", ""), "GET", 401, wantNoSession},
		{"no credential, another method", raw1("PUT", keyPort, portRoute, "", "Content-Length: 0"), "PUT", 401, wantNoSession},
		{"a wrong key off the route", raw1("GET", keyPort, "/other", "", "Authorization: Bearer "+strings.Repeat("q", 40)), "GET", 401, wantNoSession},
		// Proves SPEC §6 ("Proposed for phase O"): a valid key off the route gets 404 (O-10, K-35, K-36, K-37).
		{"another path", raw1("GET", keyPort, "/v1/other", "", auth), "GET", 404, bodyNotFound},
		{"a longer path", raw1("GET", keyPort, portRoute+"/x", "", auth), "GET", 404, bodyNotFound},
		{"an escaped spelling", raw1("GET", keyPort, "/v1/%7Bx%7D", "", auth), "GET", 404, bodyNotFound},
		{"a dot segment", raw1("GET", keyPort, "/v1/./{x}", "", auth), "GET", 404, bodyNotFound},
		{"the absolute form", raw1("GET", keyPort, "https://"+keyPort+portRoute, "", auth), "GET", 404, bodyNotFound},
		{"another method", raw1("PUT", keyPort, portRoute, "", auth, "Content-Length: 0"), "PUT", 404, bodyNotFound},
		{"HEAD", raw1("HEAD", keyPort, portRoute, "", auth), "HEAD", 404, ""},
		{"an upgrade", raw1("GET", keyPort, portRoute, "", append([]string{auth}, upgradeLines()...)...), "GET", 404, bodyNotFound},
		{"Connection: upgrade alone", raw1("GET", keyPort, portRoute, "", auth, "Connection: upgrade"), "GET", 404, bodyNotFound},
		// Proves SPEC §6 ("Proposed for phase O"): a route's largest body: 413 before the body is read, 411 for an undeclared length.
		{"too large", expect("POST", portRoute, "Content-Length: 65"), "POST", 413, bodyTooLarge},
		{"chunked", expect("POST", portRoute, "Transfer-Encoding: chunked"), "POST", 411, bodyLength},
		// Proves SPEC §6 ("Proposed for phase O"): the route binds a link's visitor too.
		{"a session off the route", raw1("GET", keyPort, "/other", "", cookieLine(cookie)), "GET", 404, bodyNotFound},
		{"a session, another method", raw1("PUT", keyPort, portRoute, "", cookieLine(cookie), "Origin: https://"+keyPort, "Content-Length: 0"), "PUT", 404, bodyNotFound},
	} {
		before := w.portSvc.count()
		resp, body := w.rawAnswer(t, keyPort, tc.req, tc.method)
		if resp.StatusCode != tc.code || body != tc.body {
			t.Fatalf("%s: %d %q; want %d %q", tc.what, resp.StatusCode, body, tc.code, tc.body)
		}
		if tc.code == 401 {
			wantKeyRefusal(t, tc.what, resp, body)
		} else {
			wantOwn(t, resp.Header, false)
		}
		if w.portSvc.count() != before {
			t.Fatalf("%s: the service was contacted", tc.what)
		}
	}
	// On the route, with the key and with the session: forwarded as
	// compared, the raw query as it came, the override headers removed.
	for _, lines := range [][]string{{auth}, {cookieLine(cookie)}} {
		lines = append(lines, "X-HTTP-Method-Override: DELETE", "X-Original-URL: /admin")
		resp, body := w.rawAnswer(t, keyPort, raw1("GET", keyPort, portRoute+"?a=%zz&b", "", lines...), "GET")
		if resp.StatusCode != http.StatusOK || body != "from the service" {
			t.Fatalf("on the route: %d %q", resp.StatusCode, body)
		}
		got := w.portSvc.last(t)
		if got.uri != portRoute+"?a=%zz&b" {
			t.Fatalf("the service saw %q", got.uri)
		}
		for _, h := range []string{"X-Http-Method-Override", "X-Original-Url"} {
			if v, ok := got.header[h]; ok {
				t.Fatalf("the service saw %s %q", h, v)
			}
		}
	}
	// A body within the largest passes, over HTTP/2 too.
	req, _ := http.NewRequest("POST", "https://"+keyPort+"/", strings.NewReader("hello"))
	req.URL.Opaque = portRoute
	req.Header = bearerHeader(k.Key)
	if resp, _ := do(t, w.client(keyPort, true), req); resp.StatusCode != http.StatusOK {
		t.Fatalf("POST within the largest: %d", resp.StatusCode)
	}
	pr, pw := io.Pipe()
	go func() { _, _ = pw.Write([]byte("x")); pw.Close() }()
	req, _ = http.NewRequest("POST", "https://"+keyPort+"/", pr)
	req.URL.Opaque = portRoute
	req.Header = bearerHeader(k.Key)
	req.ContentLength = -1
	if resp, body := do(t, w.client(keyPort, true), req); resp.StatusCode != http.StatusLengthRequired || body != bodyLength {
		t.Fatalf("undeclared length over HTTP/2: %d %q", resp.StatusCode, body)
	}
	noKeyLogged(t, w.log, k.Key, cookie, "/v1/", "%zz", "admin")
	if !logged(w.log, "request answered by blue", "status=404", "rule="+ruleRoute) {
		t.Fatal("the route's refusal is not logged by its rule")
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the route is a narrowing on an
// open portal too (O-10): any client on the route is forwarded, the path as
// compared; off it, /.portalgun/ paths included, 404 with no header of
// blue's; the override headers removed on the route.
func TestRouteOnOpenPortal(t *testing.T) {
	w := startKeys(t)
	resp, body := w.rawAnswer(t, openRouted, raw1("GET", openRouted, sockRoute+"?q", "", "X-HTTP-Method-Override: DELETE"), "GET")
	if resp.StatusCode != http.StatusOK || body != "from the service" {
		t.Fatalf("on the route: %d %q", resp.StatusCode, body)
	}
	if got := w.openSvc.last(t); got.uri != sockRoute+"?q" || got.header.Get("X-Http-Method-Override") != "" {
		t.Fatalf("the service saw %q %v", got.uri, got.header)
	}
	before := w.openSvc.count()
	for _, target := range []string{"/other", "/v1/hoo%6B", link.Path + "?t=x", logoutPath} {
		resp, body := w.rawAnswer(t, openRouted, raw1("GET", openRouted, target, ""), "GET")
		if resp.StatusCode != http.StatusNotFound || body != bodyNotFound {
			t.Fatalf("%s: %d %q", target, resp.StatusCode, body)
		}
		for _, h := range []string{"Referrer-Policy", "Cache-Control", headerAnswer, "WWW-Authenticate"} {
			if _, ok := resp.Header[h]; ok {
				t.Fatalf("%s: an open portal's refusal carries %s", target, h)
			}
		}
	}
	if w.openSvc.count() != before {
		t.Fatal("the service was contacted off the route")
	}
}

// Proves SPEC §6 ("Proposed for phase O"): without a route blue forwards
// any method and path within the request shape: on a restricted portal a
// valid key's PUT, DELETE and PATCH of any path, an escaped one and one
// that used to carry a key included, with the override headers passed; on
// an open portal the same with no credential, /.portalgun/ paths included,
// Authorization and the old key-in-the-path form passed as they came, and
// blue's X-Portalgun- headers still removed.
func TestNoRouteAnyPath(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, linkKey, 0)
	old := "/" + k.Key + "/v1/hook"
	for _, tc := range []struct{ host, method, target string }{
		{linkKey, "PUT", "/a/b"},
		{linkKey, "DELETE", "/a%2Fb?x"},
		{linkKey, "PATCH", "//double"},
		{linkKey, "GET", old},
		// Proves SPEC §6 ("Proposed for phase O"): an open portal forwards /.portalgun/ paths.
		{keyOpen, "GET", link.Path + "?t=" + strings.Repeat("a", 43)},
		{keyOpen, "POST", logoutPath},
		{keyOpen, "GET", "/.portalgun/anything"},
		// Proves SPEC §6 ("Proposed for phase O"): a path that used to carry a key is a path, forwarded on an open portal.
		{keyOpen, "GET", old},
		{keyOpen, "DELETE", "/x"},
	} {
		lines := []string{"Content-Length: 0", "X-HTTP-Method-Override: GET", "X-Portalgun-Link: forged"}
		if tc.host == linkKey {
			lines = append(lines, "Authorization: Bearer "+k.Key)
		} else {
			lines = append(lines, "Authorization: Bearer "+k.Key+" passes")
		}
		resp, body := w.rawAnswer(t, tc.host, raw1(tc.method, tc.host, tc.target, "", lines...), tc.method)
		if resp.StatusCode != http.StatusOK || body != "from the service" {
			t.Fatalf("%s %s %s: %d %q", tc.host, tc.method, tc.target, resp.StatusCode, body)
		}
		svc := w.portSvc
		if tc.host == keyOpen {
			svc = w.openSvc
		}
		got := svc.last(t)
		if got.uri != tc.target || got.header.Get("X-Http-Method-Override") != "GET" || got.header.Get(headerLink) != "" {
			t.Fatalf("%s %s: the service saw %q %v", tc.host, tc.target, got.uri, got.header)
		}
		if tc.host == keyOpen {
			if got.header.Get("Authorization") != "Bearer "+k.Key+" passes" || got.header.Get(headerKey) != "" {
				t.Fatalf("an open portal changed Authorization or set a key: %v", got.header)
			}
		}
	}
	// CONNECT and an upgrade other than a WebSocket's are refused as built.
	if resp, _ := w.rawAnswer(t, linkKey, raw1("GET", linkKey, "/", "", "Authorization: Bearer "+k.Key, "Upgrade: h2c", "Connection: Upgrade"), "GET"); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("an h2c upgrade: %d", resp.StatusCode)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a WebSocket opened with a bearer
// token on a portal without a route is forwarded (O-8), holds one of the
// name's places for requests in flight while it is open, and is cut when
// its key leaves the grant; a WebSocket without a credential gets the 401.
func TestKeyWebSocket(t *testing.T) {
	w := startKeys(t)
	k := w.newKey(t, linkKey, 0)
	open := func(h http.Header) (*websocket.Conn, error) {
		tc, err := w.dialTLS(ctxWithin(t), linkKey)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tc.Close() })
		cfg, err := websocket.NewConfig("wss://"+linkKey+"/ws", sibling)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Header = h
		return websocket.NewClient(cfg, tc)
	}
	if _, err := open(nil); err == nil {
		t.Fatal("a WebSocket without a credential opened")
	}
	ws, err := open(bearerHeader(k.Key))
	if err != nil {
		t.Fatalf("the key's WebSocket: %v", err)
	}
	wsEchoes(t, ws)
	got := w.portSvc.last(t)
	if got.header.Get(headerKey) != k.ID || got.header.Get("Authorization") != "" {
		t.Fatalf("the WebSocket's request: %v", got.header)
	}
	name := mustName(t, linkKey)
	if n := w.blue.impl.keyBusy.inFlight(name); n != 1 {
		t.Fatalf("%d places held; want the WebSocket's one", n)
	}
	// Proves SPEC §6 ("Proposed for phase O"): a WebSocket opened with a key is cut when the key leaves the grant.
	w.dropKey(linkKey, k.ID)
	wsClosed(t, ws)
	testutil.Eventually(t, within, "the WebSocket's place given back", func() bool { return w.blue.impl.keyBusy.inFlight(name) == 0 })
	noKeyLogged(t, w.log, k.Key)
}

// Proves SPEC §6 ("Proposed for phase O"): the route's rule, as a pure
// function: the path byte for byte, one of its methods, no upgrade (else
// 404), a declared length (411), at most the largest (413); and what is
// forwarded: the path as compared and the raw query.
func TestRouteRefusal(t *testing.T) {
	r := &grant.Route{Path: "/v1/hook", Methods: []string{"GET", "POST"}, MaxBody: 10}
	for _, tc := range []struct {
		what, target, method string
		upgrade              bool
		length               int64
		code                 int
		query                string
	}{
		{"passes", "/v1/hook", "GET", false, 0, 0, ""},
		{"with a query", "/v1/hook?a=%zz&b", "GET", false, 0, 0, "a=%zz&b"},
		{"an empty query", "/v1/hook?", "GET", false, 0, 0, ""},
		{"a body at the largest", "/v1/hook", "POST", false, 10, 0, ""},
		{"another path", "/v1/hooks", "GET", false, 0, 404, ""},
		{"no path", "", "GET", false, 0, 404, ""},
		{"escaped", "/v1/hoo%6B", "GET", false, 0, 404, ""},
		{"absolute form", "https://a.example.test/v1/hook", "GET", false, 0, 404, ""},
		{"asterisk", "*", "OPTIONS", false, 0, 404, ""},
		{"a fragment", "/v1/hook#x", "GET", false, 0, 404, ""},
		{"a backslash", "/v1\\hook", "GET", false, 0, 404, ""},
		{"a space", "/v1/hook ", "GET", false, 0, 404, ""},
		{"another method", "/v1/hook", "PUT", false, 0, 404, ""},
		{"a method in lower case", "/v1/hook", "get", false, 0, 404, ""},
		{"an upgrade", "/v1/hook", "GET", true, 0, 404, ""},
		{"the route's refusal comes first", "/v1/other", "GET", false, -1, 404, ""},
		{"undeclared length", "/v1/hook", "POST", false, -1, 411, ""},
		{"over the largest", "/v1/hook", "POST", false, 11, 413, ""},
		{"too long", "/v1/hook?" + strings.Repeat("a", maxRouteTarget-8), "GET", false, 0, 404, ""},
	} {
		code, _, fw := routeRefusal(r, tc.target, tc.method, tc.upgrade, tc.length)
		if code != tc.code {
			t.Errorf("%s: %d; want %d", tc.what, code, tc.code)
		}
		if code == 0 && (fw.path != r.Path || fw.rawQuery != tc.query) {
			t.Errorf("%s: forwards %q %q", tc.what, fw.path, fw.rawQuery)
		}
	}
	if code, _, _ := routeRefusal(r, "/v1/hook?"+strings.Repeat("a", maxRouteTarget-9), "GET", false, 0); code != 0 {
		t.Error("the longest target is refused")
	}
	for _, tc := range []struct {
		h    http.Header
		want bool
	}{
		{http.Header{}, false},
		{http.Header{"Upgrade": {"websocket"}}, true},
		{http.Header{"Connection": {"keep-alive, Upgrade"}}, true},
		{http.Header{"Connection": {"keep-alive"}}, false},
	} {
		if asksUpgrade(tc.h) != tc.want {
			t.Errorf("%v: %v", tc.h, !tc.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the splitting of a request-target for the route takes any bytes without failing; what it accepts begins with "/", holds only bytes from 0x21 to 0x7E and no "#" or backslash, is at most maxRouteTarget bytes, and is its path and query joined again by the first "?".
func FuzzRouteTarget(f *testing.F) {
	f.Add("/v1/hook?a=b")
	f.Add("*")
	f.Add("https://a.example.test/")
	f.Add("/\x00")
	f.Add("/a?b?c")
	f.Fuzz(func(t *testing.T, target string) {
		path, q, ok := routeTarget(target)
		if !ok {
			return
		}
		if len(target) > maxRouteTarget || !strings.HasPrefix(path, "/") || strings.ContainsAny(target, "#\\") || strings.Contains(path, "?") {
			t.Fatalf("accepted a target outside the rule")
		}
		for i := 0; i < len(target); i++ {
			if target[i] < 0x21 || target[i] > 0x7E {
				t.Fatalf("accepted a byte outside the rule")
			}
		}
		joined := path
		if len(path) < len(target) {
			joined += "?" + q
		}
		if joined != target {
			t.Fatalf("the parts do not make the target")
		}
	})
}

// Proves SPEC §6 ("Proposed for phase O"): the rule of step 2, as a pure
// function: one Authorization line that key.Bearer reads, whose hash the
// grant lists under the name, not expired, before credentials_until; no
// header, two lines, another scheme, a listed key's hash under another name
// and an expired key are no key.
func TestBearerKey(t *testing.T) {
	tok := strings.Repeat("t", 40)
	h, _ := key.HashOf(tok)
	listed := grant.Key{ID: strings.Repeat("a", 32), Hash: h.Text(), Expires: 100}
	d := dest{keys: map[key.Hash]*grant.Key{h: &listed}, credsUntil: 200}
	for _, tc := range []struct {
		what string
		auth []string
		d    dest
		now  int64
		want bool
	}{
		{"listed", []string{"Bearer " + tok}, d, 50, true},
		{"BEARER", []string{"BEARER " + tok}, d, 50, true},
		{"no header", nil, d, 50, false},
		{"two lines", []string{"Bearer " + tok, "Bearer " + tok}, d, 50, false},
		{"Basic", []string{"Basic " + tok}, d, 50, false},
		{"another portal's keys", []string{"Bearer " + tok}, dest{credsUntil: 200}, 50, false},
		{"expired", []string{"Bearer " + tok}, d, 100, false},
		{"past the window", []string{"Bearer " + tok}, dest{keys: d.keys, credsUntil: 50}, 50, false},
	} {
		kr, ok := bearerKey(tc.auth, tc.d, tc.now)
		if ok != tc.want || (ok && (kr.key != listed || kr.hash != h)) {
			t.Errorf("%s: %v %v", tc.what, kr, ok)
		}
	}
}
