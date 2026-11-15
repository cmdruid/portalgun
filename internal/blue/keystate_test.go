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

// failingKeys is a write to the state directory that fails for the keys
// file while fail is set.
func failingKeys(fail *atomic.Bool) func(*fixtureOpts) {
	return func(o *fixtureOpts) {
		o.write = func(orig func(string, []byte) error) func(string, []byte) error {
			return func(name string, data []byte) error {
				if name == accessKeysFile && fail.Load() {
					return errTestWrite
				}
				return orig(name, data)
			}
		}
	}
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

// Proves SPEC §6 ("Proposed for phase K"): [K-18, K-21, K-87] keys are kept
// in blue's state: a key survives a restart of blue and still works there;
// a revoked key is refused at the edge after a restart, the service not
// contacted; the keys file holds no key, and blue's log no key and no path.
func TestKeysSurviveRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	w.startOn(s, c, nil)
	w.sendAccepted(t, w.entries(w.socks.me), nil)
	kept := w.newKey(t, keyPort, 0, "kept")
	gone := w.newKey(t, keyPort, 0, "gone")
	if v, err := w.blue.RevokeKey(w.socks.me, mustName(t, keyPort), gone.ID); err != nil || !v.Saved || v.Keys != 1 {
		t.Fatalf("revoke: %+v, %v", v, err)
	}
	file, err := os.ReadFile(filepath.Join(s.dir.Path(), accessKeysFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(file), kept.Key) || !strings.Contains(string(file), kept.ID) || strings.Contains(string(file), gone.ID) {
		t.Fatal("the keys file holds a key, or not the kept key's identifier, or the revoked key")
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
	ks, err := w.blue.Keys(w.socks.me, mustName(t, keyPort))
	if err != nil || len(ks) != 1 || ks[0].ID != kept.ID {
		t.Fatalf("the list after a restart: %v, %v", ks, err)
	}
	for _, r := range []*recorder{logs, w.log} {
		noKeyLogged(t, r, kept.Key, gone.Key, portRoute, "/v1/")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-6, K-7, K-19] a new grant
// that changes a key name's mode, its destination's kind, its key
// generation or its account ends the keys made under the old entry: each is
// refused at the edge at once and after a restart, the service never
// contacted; a change of the port or of the route's path does not, and the
// key works at the new route, at once and after a restart.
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
		{"the mode, key to link,key", func(_ *world, e *grant.Entry) { e.Mode, e.Generation = grant.ModeLinkKey, 1 }, true, portRoute},
		{"the destination's kind, port to socket", func(_ *world, e *grant.Entry) { e.Port, e.Socket = 0, "svc" }, true, portRoute},
		{"the key generation", func(_ *world, e *grant.Entry) { e.KeyGeneration = 2 }, true, portRoute},
		{"the account", func(_ *world, e *grant.Entry) { e.Account = &grant.Account{Name: "other", UID: otherUID} }, true, portRoute},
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

// Proves SPEC §6 ("Proposed for phase K"): [K-21, K-6] a keys file that does
// not belong with the grant in force at start (its key made under key
// generation 1, put back after a grant at generation 2 ended it) brings back
// no key: blue ends it at start, and it is refused at the first request.
func TestOlderKeysFileEndsKeys(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	w.startOn(s, c, nil)
	base := keyedEntry(keyPort, grant.ModeKey, w.port, "", grant.Account{Name: "svc", UID: ownerUID}, portRoute)
	w.sendAccepted(t, []grant.Entry{base}, nil)
	k := w.newKey(t, keyPort, 0, "")
	path := filepath.Join(s.dir.Path(), accessKeysFile)
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	next := base
	next.KeyGeneration = 2
	w.sendAccepted(t, []grant.Entry{next}, nil)
	w.stop()
	if err := os.WriteFile(path, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	w.startOn(s, c, nil)
	if ks, err := w.blue.Keys(w.socks.me, mustName(t, keyPort)); err != nil || len(ks) != 0 {
		t.Fatalf("the keys at start: %v, %v", ks, err)
	}
	if !logged(w.log, "keys ended: the name does not take keys in the stored grant, or its entry differs", "keys=1") {
		t.Fatalf("the ending at start is not logged: %q", w.log.all())
	}
	testutil.Eventually(t, within, "the stored grant served", func() bool { return w.servingIs(keyPort) })
	resp, body := w.keyStatus(t, keyPort, k.Key, portRoute)
	wantKeyRefusal(t, "the restored key", resp, body)
	if w.portSvc.count() != 0 {
		t.Fatal("the restored key reached the service")
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-21, K-88] a keys file that is
// refused (here, not JSON) serves no key and raises the keys alarm, as an
// unreadable links file raises the links alarm; link names and open names
// are served all the same.
func TestCorruptKeysFile(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	openSvc := &linkService{}
	open := httptest.NewServer(openSvc)
	t.Cleanup(open.Close)
	const openName = "o.example.test"
	w.startOn(s, c, nil)
	w.sendAccepted(t, append(w.entries(w.socks.me), static(openName, grant.ModeOpen, servicePort(t, open))), nil)
	k := w.newKey(t, keyPort, 0, "")
	m, err := w.blue.NewLink(w.socks.me, mustName(t, linkKey), link.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	cookie := w.confirm(t, linkKey, m.URL[len(m.URL)-link.SecretLen:])
	w.stop()
	if err := os.WriteFile(filepath.Join(s.dir.Path(), accessKeysFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.restart(t, s, c, keyPort, nil)
	if raised(w.log, alarmKeys, keysUnread) != 1 || !logged(w.log, "the keys file is not valid; starting with no keys") {
		t.Fatalf("the alarm: %q", w.log.all())
	}
	resp, body := w.keyStatus(t, keyPort, k.Key, portRoute)
	wantKeyRefusal(t, "a key of a refused file", resp, body)
	if w.portSvc.count() != 0 {
		t.Fatal("a key of a refused file reached the service")
	}
	// The link name: its session still works.
	if st := w.statusWith(t, linkKey, "/page", cookie); st != http.StatusOK {
		t.Fatalf("the session on the link name: %d", st)
	}
	if got := w.portSvc.last(t); got.header.Get(headerLink) != m.ID {
		t.Fatalf("the session's request: %v", got.header)
	}
	// The open name.
	if resp, body := get(t, w.client(openName, true), "https://"+openName+"/", nil); resp.StatusCode != http.StatusOK || body != "from the service" {
		t.Fatalf("the open name: %d %q", resp.StatusCode, body)
	}
	// Proves SPEC §6 ("Proposed for phase K"): [K-21] a new key may still be made; it replaces the refused file.
	k2 := w.newKey(t, keyPort, 0, "")
	if resp, _ := w.keyStatus(t, keyPort, k2.Key, portRoute); resp.StatusCode != http.StatusOK {
		t.Fatalf("a new key: %d", resp.StatusCode)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): [K-18, K-88] when the keys cannot
// be saved: a key is not made (ErrKeyNotSaved) and none is held; a
// revocation is in force at once, reported as not saved, logged and
// alarmed, as a link's.
func TestKeysNotSaved(t *testing.T) {
	var fail atomic.Bool
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	w.startOn(s, c, failingKeys(&fail))
	base := keyedEntry(keyPort, grant.ModeKey, w.port, "", grant.Account{Name: "svc", UID: ownerUID}, portRoute)
	w.sendAccepted(t, []grant.Entry{base}, nil)
	name := mustName(t, keyPort)

	fail.Store(true)
	if _, err := w.blue.NewKey(w.socks.me, name, 0, ""); !errors.Is(err, ErrKeyNotSaved) {
		t.Fatalf("NewKey with a failing write: %v", err)
	}
	if ks, err := w.blue.Keys(w.socks.me, name); err != nil || len(ks) != 0 {
		t.Fatalf("a key not saved is held: %v, %v", ks, err)
	}
	if !logged(w.log, "key not made", "reason=could not be saved") || raised(w.log, alarmKeys, keysUnsaved) != 1 {
		t.Fatalf("not logged or alarmed: %q", w.log.all())
	}

	fail.Store(false)
	k := w.newKey(t, keyPort, 0, "")
	gone := w.newKey(t, keyPort, 0, "")

	// A revocation that cannot be saved: in force at once, reported.
	fail.Store(true)
	v, err := w.blue.RevokeKey(w.socks.me, name, gone.ID)
	if err != nil || v.Saved || v.Keys != 1 {
		t.Fatalf("revoke with a failing write: %+v, %v", v, err)
	}
	if !logged(w.log, "keys change not saved; it is in force until blue restarts") {
		t.Fatal("the revocation not saved is not logged")
	}
	before := w.portSvc.count()
	resp, body := w.keyStatus(t, keyPort, gone.Key, portRoute)
	wantKeyRefusal(t, "a key revoked though not saved", resp, body)
	if w.portSvc.count() != before {
		t.Fatal("a revoked key reached the service")
	}
	if resp, _ := w.keyStatus(t, keyPort, k.Key, portRoute); resp.StatusCode != http.StatusOK {
		t.Fatalf("the key not revoked: %d", resp.StatusCode)
	}

	// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the
	// owner on 2026-11-14): a grant that ends the keys while they cannot be
	// saved is accepted, and the key it ends is refused at the edge at once.
	next := base
	next.KeyGeneration = 2
	w.sendAccepted(t, []grant.Entry{next}, nil)
	if n := w.log.count("keys change not saved; it is in force until blue restarts"); n != 2 {
		t.Fatalf("keys changes not saved logged %d times; want 2 (the revocation, the grant)", n)
	}
	before = w.portSvc.count()
	resp, body = w.keyStatus(t, keyPort, k.Key, portRoute)
	wantKeyRefusal(t, "a key the unsaved grant ended", resp, body)
	if w.portSvc.count() != before {
		t.Fatal("a key the grant ended reached the service")
	}
	all, err := w.blue.RevokeKeys(w.socks.me, name)
	if err != nil || all.Keys != 0 {
		t.Fatalf("revoke all after the grant: %+v, %v", all, err)
	}
	noKeyLogged(t, w.log, k.Key, gone.Key, portRoute, "/v1/")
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
	m, err := w.blue.NewLink(w.socks.me, mustName(t, linkKey), link.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	cookie := w.confirm(t, linkKey, m.URL[len(m.URL)-link.SecretLen:])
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
	if _, err := w.blue.RevokeKey(w.socks.me, name, revoked.ID); err != nil {
		t.Fatal(err)
	}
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
		{what: "the owner check refused", setup: func() { w.foreign.Store(true) }, once: func() {
			if resp, body := w.keyStatus(t, hold, k.Key, route); resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("the owner check: %d %q", resp.StatusCode, body)
			}
		}, after: func() { w.foreign.Store(false) }},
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
		for range 43 {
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

// Proves SPEC §6 ("Proposed for phase K"): [K-72, K-76] the report carries,
// for each name that takes keys, how many keys are live: a name that takes
// keys alone with no link and no session; a name with both ways in its
// links, sessions and keys together; keys revoked are not counted; and the
// report validates.
func TestReportCountsKeys(t *testing.T) {
	w := startKeys(t)
	me := w.socks.me
	w.newKey(t, keySock, 0, "")
	gone := w.newKey(t, keySock, 0, "")
	w.newKey(t, keySock, 0, "")
	if _, err := w.blue.RevokeKey(me, mustName(t, keySock), gone.ID); err != nil {
		t.Fatal(err)
	}
	w.newKey(t, keyPort, 0, "")
	w.newKey(t, linkKey, 0, "")
	if _, err := w.blue.NewLink(me, mustName(t, linkKey), link.DefaultOptions()); err != nil {
		t.Fatal(err)
	}
	m, err := w.blue.NewLink(me, mustName(t, linkKey), link.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	w.confirm(t, linkKey, m.URL[len(m.URL)-link.SecretLen:])
	want := []grant.LinkCount{
		{Name: keySock, Keys: 2},
		{Name: keyPort, Keys: 1},
		{Name: linkKey, Links: 1, Sessions: 1, Keys: 1},
	}
	slices.SortFunc(want, func(a, b grant.LinkCount) int { return strings.Compare(a.Name, b.Name) })
	r := w.waitReport("the counts of keys", func(r *grant.Report) bool { return slices.Equal(r.Links, want) })
	if err := r.Validate(); err != nil {
		t.Fatalf("the report does not validate: %v", err)
	}
	// Revoking every key of the name with both ways in leaves its links.
	if _, err := w.blue.RevokeKeys(me, mustName(t, linkKey)); err != nil {
		t.Fatal(err)
	}
	want[slices.IndexFunc(want, func(l grant.LinkCount) bool { return l.Name == linkKey })].Keys = 0
	r = w.waitReport("the keys revoked", func(r *grant.Report) bool { return slices.Equal(r.Links, want) })
	if err := r.Validate(); err != nil {
		t.Fatalf("the report does not validate: %v", err)
	}
}
