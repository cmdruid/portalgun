package blue

import (
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// startOn starts blue for w on s's state with clock c, with w's
// configuration and what more changes; a blue started before keeps its
// grants' serial numbers.
func (w *keyWorld) startOn(s *sameRed, c *testutil.Clock, more func(*fixtureOpts)) {
	var serial int64
	if w.fixture != nil {
		serial = w.serial
	}
	w.fixture = s.start(c, func(o *fixtureOpts) {
		o.config = w.config
		if more != nil {
			more(o)
		}
	})
	w.serial = serial
}

// restart stops blue and starts it again on the same state, and waits until
// the stored grant serves host again.
func (w *keyWorld) restart(t *testing.T, s *sameRed, c *testutil.Clock, host string, more func(*fixtureOpts)) {
	t.Helper()
	w.stop()
	w.startOn(s, c, more)
	testutil.Eventually(t, within, "the stored grant served again", func() bool {
		return slices.ContainsFunc(w.blue.Serving(), func(n names.Name) bool { return n.String() == host })
	})
}

// keyStatus sends a GET with key to host's path on a connection of its own
// and returns the answer.
func (w *keyWorld) keyStatus(t *testing.T, host, key, path string) (*http.Response, string) {
	t.Helper()
	return w.rawAnswer(t, host, request("GET", host, "/"+key+path, ""), "GET")
}

// noKeyLogged fails the test if a line of blue's log holds any of secrets
// (keys, and paths).
func noKeyLogged(t *testing.T, r *recorder, secrets ...string) {
	t.Helper()
	for _, l := range r.all() {
		for _, s := range secrets {
			if s != "" && strings.Contains(l, s) {
				t.Fatalf("log line repeats a key or a path: %s", l)
			}
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a key lives in the grant: it
// works after a restart of blue, from the stored grant; a key the grant no
// longer lists is refused at the edge after a restart, the service not
// contacted; blue keeps no file of keys, nothing in its state directory
// holds a key, and its log holds no key and no path.
func TestKeysSurviveRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	w.startOn(s, c, nil)
	w.sendAccepted(t, w.entries(w.socks.me), nil)
	kept := w.newKey(t, keyPort, 0, "kept")
	gone := w.newKey(t, keyPort, 0, "gone")
	w.dropKey(keyPort, gone.ID)
	if _, err := os.Stat(filepath.Join(s.dir.Path(), accessKeysFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("blue keeps a file of keys: %v", err)
	}
	err := filepath.WalkDir(s.dir.Path(), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err == nil && (strings.Contains(string(b), kept.Key) || strings.Contains(string(b), gone.Key)) {
			t.Errorf("%s holds a key", filepath.Base(path))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	logs := w.log
	w.restart(t, s, c, keyPort, nil)

	resp, body := w.keyStatus(t, keyPort, gone.Key, "/v1/{x}")
	wantKeyRefusal(t, "a revoked key after a restart", resp, body)
	if w.portSvc.count() != 0 {
		t.Fatal("a revoked key reached the service after a restart")
	}
	resp, body = w.keyStatus(t, keyPort, kept.Key, portRoute)
	if resp.StatusCode != http.StatusOK || body != "from the service" {
		t.Fatalf("the kept key after a restart: %d %q", resp.StatusCode, body)
	}
	if got := w.portSvc.last(t); got.header.Get(headerKey) != kept.ID || got.header.Get(headerPayload) != "kept" {
		t.Fatalf("the service was told %v", got.header)
	}
	for _, r := range []*recorder{logs, w.log} {
		noKeyLogged(t, r, kept.Key, gone.Key, portRoute, "/v1/")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a key lives exactly while the
// grant in force lists it under its name: a grant that no longer lists it
// ends it at the edge at once and after a restart, the service never
// contacted; a grant that still lists it under a changed entry (its mode,
// its port, its route's path) keeps it, and it works at the new route, at
// once and after a restart. (The admin ends a portal's keys when its
// destination or access changes, by closing it.)
func TestKeyEntryChangesAtTheEdge(t *testing.T) {
	type world struct {
		*keyWorld
		other *linkService // the service on the second port
	}
	for _, tc := range []struct {
		what string
		edit func(w *world, e *grant.Entry)
		ends bool
		path string // the route's path after the change
	}{
		{"no longer listed", func(_ *world, e *grant.Entry) { e.Keys = []grant.Key{} }, true, portRoute},
		{"no longer listed, the mode key to link,key", func(_ *world, e *grant.Entry) {
			e.Mode, e.Generation, e.Keys = grant.ModeLinkKey, 1, []grant.Key{}
		}, true, portRoute},
		{"the mode, key to link,key", func(_ *world, e *grant.Entry) { e.Mode, e.Generation = grant.ModeLinkKey, 1 }, false, portRoute},
		{"the port", func(w *world, e *grant.Entry) { e.Port = w.morePorts[0] }, false, portRoute},
		{"the route's path", func(_ *world, e *grant.Entry) {
			r := *e.Route
			r.Path = "/v2/hook"
			e.Route = &r
		}, false, "/v2/hook"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			s := newSameRed(t)
			c := testutil.NewClock(time.Now())
			w := &world{keyWorld: newKeyWorld(t), other: &linkService{}}
			second := httptest.NewServer(w.other)
			t.Cleanup(second.Close)
			w.morePorts = []int{servicePort(t, second)}
			w.startOn(s, c, nil)
			base := keyedEntry(keyPort, grant.ModeKey, w.port, "", grant.Account{Name: "svc", UID: ownerUID}, portRoute)
			w.sendAccepted(t, []grant.Entry{base}, nil)
			k := w.newKey(t, keyPort, 0, "")
			next := base
			tc.edit(w, &next)
			if next.Keys != nil {
				// The listing is the admin's: the key is taken out of it.
				w.dropKey(keyPort, k.ID)
				next.Keys = nil
			}
			w.sendAccepted(t, []grant.Entry{next}, nil)
			check := func(when string) {
				t.Helper()
				before := w.portSvc.count() + w.other.count()
				resp, body := w.keyStatus(t, keyPort, k.Key, tc.path)
				if tc.ends {
					if next.Mode.HasLink() {
						// No live key: judged by the rules for links (K-39).
						if resp.StatusCode != http.StatusUnauthorized || body != wantNoSession {
							t.Fatalf("%s: %d %q; want the link name's 401", when, resp.StatusCode, body)
						}
					} else {
						wantKeyRefusal(t, when, resp, body)
					}
					if n := w.portSvc.count() + w.other.count() + w.sockSvc.count(); n != 0 {
						t.Fatalf("%s: the service was contacted %d times", when, n)
					}
					return
				}
				if resp.StatusCode != http.StatusOK || body != "from the service" || w.portSvc.count()+w.other.count() != before+1 {
					t.Fatalf("%s: %d %q", when, resp.StatusCode, body)
				}
			}
			check("at once")
			w.restart(t, s, c, keyPort, nil)
			check("after a restart")
			if !tc.ends && w.port != next.Port && w.other.count() != 2 {
				t.Fatalf("the new port's service had %d requests; want 2", w.other.count())
			}
			noKeyLogged(t, w.log, k.Key, portRoute, "/v1/", "/v2/")
		})
	}
}

// cleaningService is a service that answers with what only blue may send:
// a cookie of blue's name and X-Portalgun-Answer, beside a cookie of its
// own; it records what it received.
type cleaningService struct{ linkService }

func (s *cleaningService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.seen = append(s.seen, seenRequest{host: r.Host, uri: r.RequestURI, header: r.Header.Clone()})
	s.mu.Unlock()
	w.Header().Add("Set-Cookie", link.CookieName+"=forged; Path=/; Secure; HttpOnly")
	w.Header().Add("Set-Cookie", "own=1; Path=/")
	w.Header().Set(headerAnswer, "forged")
	w.Header().Set("X-Other", "kept")
	_, _ = io.WriteString(w, "from the service")
}

// Proves SPEC §6 ("Proposed for phase K"): [K-31, K-39, K-40] on a name with
// both ways in, a client holding a live session and a live key that sends a
// key's request: the service sees no cookie of blue's (its other cookies
// pass), sees X-Portalgun-Key and neither X-Portalgun-Link nor
// X-Portalgun-Session; the service's cookie of blue's name and its
// X-Portalgun-Answer are removed from the answer. The same client's request
// without the key is served by its session, with the link's headers and no
// X-Portalgun-Key. Blue's own refusals of a key's request on such a name
// carry blue's headers, as on a link name.
func TestLinkKeyCleaning(t *testing.T) {
	w := newKeyWorld(t)
	svc := &cleaningService{}
	srv := httptest.NewServer(svc)
	t.Cleanup(srv.Close)
	w.morePorts = []int{servicePort(t, srv)}
	w.fixture = startFixture(t, fixtureOpts{config: w.config})
	both := keyedEntry(linkKey, grant.ModeLinkKey, w.morePorts[0], "", grant.Account{Name: "svc", UID: ownerUID}, sockRoute)
	w.sendAccepted(t, []grant.Entry{both}, nil)
	m, token := w.makeLink(t, linkKey, link.DefaultOptions())
	cookie := w.confirm(t, linkKey, token)
	k := w.newKey(t, linkKey, 0, "prog")
	cookies := http.Header{"Cookie": {"own=1; " + link.CookieName + "=" + cookie + "; other=2"}}

	for _, proto := range protocols {
		resp, body := get(t, w.client(linkKey, proto.h2), "https://"+linkKey+"/"+k.Key+sockRoute, cookies)
		if resp.StatusCode != http.StatusOK || body != "from the service" {
			t.Fatalf("%s: the key's request: %d %q", proto.name, resp.StatusCode, body)
		}
		got := svc.last(t)
		if strings.Contains(strings.Join(got.header.Values("Cookie"), ";"), link.CookieName) || strings.Contains(strings.Join(got.header.Values("Cookie"), ";"), cookie) {
			t.Fatalf("%s: the service saw blue's cookie: %q", proto.name, got.header.Values("Cookie"))
		}
		if c := strings.Join(got.header.Values("Cookie"), "; "); !strings.Contains(c, "own=1") || !strings.Contains(c, "other=2") {
			t.Fatalf("%s: the other cookies did not pass: %q", proto.name, c)
		}
		if got.header.Get(headerKey) != k.ID || got.header.Get(headerPayload) != "prog" {
			t.Fatalf("%s: the key's headers: %v", proto.name, got.header)
		}
		for _, h := range []string{headerLink, headerSession} {
			if _, ok := got.header[h]; ok {
				t.Fatalf("%s: the key's request carries %s", proto.name, h)
			}
		}
		for _, c := range resp.Header.Values("Set-Cookie") {
			if strings.HasPrefix(c, link.CookieName+"=") {
				t.Fatalf("%s: the service's cookie of blue's name reached the client", proto.name)
			}
		}
		if len(resp.Header.Values("Set-Cookie")) != 1 || resp.Header.Get("X-Other") != "kept" {
			t.Fatalf("%s: the service's own cookie or header was removed: %v", proto.name, resp.Header)
		}
		if _, ok := resp.Header[headerAnswer]; ok {
			t.Fatalf("%s: the service's X-Portalgun-Answer reached the client", proto.name)
		}
		if resp.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s: no Referrer-Policy", proto.name)
		}

		// The same client without the key: served by its session.
		resp, body = get(t, w.client(linkKey, proto.h2), "https://"+linkKey+"/page", cookies)
		if resp.StatusCode != http.StatusOK || body != "from the service" {
			t.Fatalf("%s: the session's request: %d %q", proto.name, resp.StatusCode, body)
		}
		got = svc.last(t)
		if got.header.Get(headerLink) != m.ID || got.header.Get(headerSession) == "" {
			t.Fatalf("%s: the session's headers: %v", proto.name, got.header)
		}
		if _, ok := got.header[headerKey]; ok {
			t.Fatalf("%s: the session's request carries %s", proto.name, headerKey)
		}

		// A live key outside its route is no key on the name: the request
		// is judged by the rules for links, and so served by the session,
		// as a request with an ended key would be.
		before := svc.count()
		resp, body = get(t, w.client(linkKey, proto.h2), "https://"+linkKey+"/"+k.Key+"/v1/other", cookies)
		if resp.StatusCode != http.StatusOK || body != "from the service" || svc.count() != before+1 {
			t.Fatalf("%s: a live key outside the route with a session: %d %q", proto.name, resp.StatusCode, body)
		}
		got = svc.last(t)
		if got.header.Get(headerSession) == "" || got.header.Get(headerKey) != "" {
			t.Fatalf("%s: outside the route, not a session's request: %v", proto.name, got.header)
		}
	}
	noKeyLogged(t, w.log, k.Key, sockRoute, "/v1/", cookie)
}

// holdService holds each plain request until it is released, and for the
// query "hang" until the request ends; for the query "cut" it begins an
// answer and aborts it. It signals each request it holds on entered.
type holdService struct {
	entered chan struct{}
	seen    atomic.Int64
	mu      sync.Mutex
	gate    chan struct{}
}

func newHoldService() *holdService {
	return &holdService{entered: make(chan struct{}, 1000), gate: make(chan struct{})}
}

func (s *holdService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.seen.Add(1)
	switch r.URL.RawQuery {
	case "cut":
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "0123456789")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	case "hang":
		s.entered <- struct{}{}
		<-r.Context().Done()
		return
	}
	s.mu.Lock()
	g := s.gate
	s.mu.Unlock()
	s.entered <- struct{}{}
	select {
	case <-g:
	case <-r.Context().Done():
	}
	_, _ = io.WriteString(w, "held")
}

// release lets every request held go, and holds those that come after.
func (s *holdService) release() {
	s.mu.Lock()
	close(s.gate)
	s.gate = make(chan struct{})
	s.mu.Unlock()
}

// wait waits for n requests to have been held.
func (s *holdService) wait(t *testing.T, n int) {
	t.Helper()
	for range n {
		select {
		case <-s.entered:
		case <-time.After(within):
			t.Fatal("the service did not receive the request")
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-38, K-32] at most
// MaxKeyRequests requests by key at once for one name: one more gets blue's
// 503 with its fixed body, the service not contacted, while another key
// name and an open name are served; requests without a live key, or outside
// the key's route, never get the 503 and take no place; once the held
// requests end, the name admits again. Every way a request by key ends
// gives its place back: refused by the route, 411, 413, the service down,
// the owner check refused, the client gone, the service's answer aborted;
// after 301 of them the full number is admitted again.
func TestKeyRequestsLimit(t *testing.T) {
	const (
		hold    = "hold.example.test"
		openFor = "o.example.test"
		limit   = 3
		route   = "/h"
	)
	w := newKeyWorld(t)
	hs := newHoldService()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	var srvMu sync.Mutex
	srv := &http.Server{Handler: hs}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		srvMu.Lock()
		defer srvMu.Unlock()
		srv.Close()
	})
	w.morePorts = []int{ln.Addr().(*net.TCPAddr).Port}
	openSvc := httptest.NewServer(&linkService{})
	t.Cleanup(openSvc.Close)
	w.fixture = startFixture(t, fixtureOpts{config: func(c *Config) {
		w.config(c)
		c.MaxKeyRequests = limit
	}})
	svc := grant.Account{Name: "svc", UID: ownerUID}
	held := keyedEntry(hold, grant.ModeKey, w.morePorts[0], "", svc, route)
	w.sendAccepted(t, []grant.Entry{
		held,
		keyedEntry(keyPort, grant.ModeKey, w.port, "", svc, portRoute),
		static(openFor, grant.ModeOpen, servicePort(t, openSvc)),
	}, nil)
	name := mustName(t, hold)
	k := w.newKey(t, hold, 0, "")
	revoked := w.newKey(t, hold, 0, "")
	w.dropKey(hold, revoked.ID)
	other := w.newKey(t, keyPort, 0, "")
	target := "https://" + hold + "/" + k.Key + route
	p := w.blue.impl

	// fill holds limit requests, and returns their answers' statuses.
	fill := func() chan int {
		out := make(chan int, limit)
		for range limit {
			go func() {
				resp, err := w.client(hold, false).Get(target)
				if err != nil {
					out <- 0
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				out <- resp.StatusCode
			}()
		}
		hs.wait(t, limit)
		return out
	}
	drain := func(out chan int) {
		t.Helper()
		hs.release()
		for range limit {
			if st := <-out; st != http.StatusOK {
				t.Fatalf("a held request ended %d", st)
			}
		}
	}

	out := fill()
	seen := hs.seen.Load()
	resp, body := w.keyStatus(t, hold, k.Key, route)
	if resp.StatusCode != http.StatusServiceUnavailable || body != bodyKeyBusy || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("over the limit: %d %q", resp.StatusCode, body)
	}
	if hs.seen.Load() != seen {
		t.Fatal("the request over the limit reached the service")
	}
	if !logged(w.log, "request answered by blue", "name="+hold, "status=503", "rule="+ruleKeyBusy) {
		t.Fatalf("the 503 is not logged by its rule: %q", w.log.all())
	}
	// Proves SPEC §6 ("Proposed for phase K"): [K-32, K-38] requests without a live key, or outside the route, get the one refusal, never the 503.
	for _, tc := range []struct{ what, key, path string }{
		{"no key", "", route}, {"a revoked key", revoked.Key, route}, {"another name's key", other.Key, route},
		{"outside the route", k.Key, "/other"},
	} {
		target := tc.path
		if tc.key != "" {
			target = "/" + tc.key + tc.path
		}
		resp, body := w.rawAnswer(t, hold, request("GET", hold, target, ""), "GET")
		wantKeyRefusal(t, tc.what+" while the name is full", resp, body)
	}
	// Proves SPEC §6 ("Proposed for phase K"): [K-38] the limit is the name's: another key name and an open name are served meanwhile.
	if resp, _ := w.keyStatus(t, keyPort, other.Key, portRoute); resp.StatusCode != http.StatusOK {
		t.Fatalf("another key name while the name is full: %d", resp.StatusCode)
	}
	if resp, _ := get(t, w.client(openFor, true), "https://"+openFor+"/", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("an open name while the name is full: %d", resp.StatusCode)
	}
	if hs.seen.Load() != seen {
		t.Fatal("a refused request reached the service")
	}
	drain(out)
	testutil.Eventually(t, within, "the places given back", func() bool { return p.keyBusy.inFlight(name) == 0 })
	raw := func(req string) *rawConn {
		rc := w.rawTo(t, hold)
		rc.write(req)
		return rc
	}
	// The service's answer to "cut" begins with 200 and is then cut.
	rc := raw(request("GET", hold, "/"+k.Key+route+"?cut", ""))
	if resp, err := http.ReadResponse(rc.br, nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("after the held requests ended: %v", err)
	}

	// Every way a request by key ends gives its place back.
	free := func(what string) {
		t.Helper()
		testutil.Eventually(t, within, what+": the place given back", func() bool { return p.keyBusy.inFlight(name) == 0 })
	}
	kinds := []struct {
		what  string
		setup func()
		once  func()
		after func()
	}{
		{what: "refused by the route", once: func() {
			resp, body := w.keyStatus(t, hold, k.Key, "/other")
			wantKeyRefusal(t, "refused by the route", resp, body)
		}},
		{what: "length not declared", once: func() {
			rc := raw("POST /" + k.Key + route + " HTTP/1.1\r\nHost: " + hold + "\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
			if resp, _ := rc.response("POST"); resp.StatusCode != http.StatusLengthRequired {
				t.Fatalf("411: %d", resp.StatusCode)
			}
		}},
		{what: "too large", once: func() {
			rc := raw("POST /" + k.Key + route + " HTTP/1.1\r\nHost: " + hold + "\r\nContent-Length: 65\r\n\r\n" + strings.Repeat("x", 65))
			if resp, _ := rc.response("POST"); resp.StatusCode != http.StatusRequestEntityTooLarge {
				t.Fatalf("413: %d", resp.StatusCode)
			}
		}},
		{what: "the service down", setup: func() {
			srvMu.Lock()
			srv.Close()
			srvMu.Unlock()
		}, once: func() {
			if resp, body := w.keyStatus(t, hold, k.Key, route); resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("the service down: %d %q", resp.StatusCode, body)
			}
		}, after: func() {
			l, err := net.Listen("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			srvMu.Lock()
			srv = &http.Server{Handler: hs}
			s := srv
			srvMu.Unlock()
			go func() { _ = s.Serve(l) }()
		}},
		{what: "the client gone", once: func() {
			rc := raw(request("GET", hold, "/"+k.Key+route+"?hang", ""))
			hs.wait(t, 1)
			rc.tc.Close()
		}},
		{what: "the answer aborted", once: func() {
			rc := raw(request("GET", hold, "/"+k.Key+route+"?cut", ""))
			_, _ = io.Copy(io.Discard, rc.br)
		}},
	}
	total := 0
	for _, kind := range kinds {
		if kind.setup != nil {
			kind.setup()
		}
		for range 50 {
			kind.once()
			free(kind.what)
			total++
		}
		if kind.after != nil {
			kind.after()
		}
	}
	if total < 300 {
		t.Fatalf("only %d requests", total)
	}
	// The full number is admitted again, and one more is not.
	out = fill()
	if resp, _ := w.keyStatus(t, hold, k.Key, route); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("over the limit again: %d", resp.StatusCode)
	}
	drain(out)
	noKeyLogged(t, w.log, k.Key, revoked.Key, other.Key, route+" ", "/v1/", "hang", "cut")
}
