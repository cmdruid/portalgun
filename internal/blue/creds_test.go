package blue

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §6 ("Proposed for phase N"): the rule of a key on a request,
// by itself: the key is one the grant lists under the request's name, found
// by its hash; its expiry, if it has one, has not come; and blue's time is
// before the grant's credentials_until.
func TestUsableKey(t *testing.T) {
	a, b := key.Hash{1}, key.Hash{2}
	keys := map[key.Hash]*grant.Key{
		a: {ID: strings.Repeat("a", 32), Minted: true},
		b: {ID: strings.Repeat("b", 32), Expires: 100},
	}
	for _, c := range []struct {
		name  string
		keys  map[key.Hash]*grant.Key
		until int64
		h     key.Hash
		now   int64
		want  bool
	}{
		{"listed", keys, 200, a, 50, true},
		{"listed with an expiry, before it", keys, 200, b, 99, true},
		// Proves SPEC §6 ("Proposed for phase N"): a key is no key at its expiry, by blue's time.
		{"at its expiry", keys, 200, b, 100, false},
		// Proves SPEC §6 ("Proposed for phase N"): a key is no key at the grant's credentials_until.
		{"at credentials_until", keys, 200, a, 200, false},
		{"no credentials_until", keys, 0, a, 1, false},
		// Proves SPEC §6 ("Proposed for phase N"): a key not listed under the name is no key.
		{"not listed", keys, 200, key.Hash{3}, 50, false},
		{"a name with no keys", nil, 200, a, 50, false},
	} {
		k, ok := usableKey(c.keys, c.until, c.h, c.now)
		if ok != c.want || (ok && k != *c.keys[c.h]) {
			t.Errorf("%s: %+v %v; want %v", c.name, k, ok, c.want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a program's key is the one the
// grant in force lists under the name: it reaches the service; a key of
// another name, one never listed, and one the grant no longer lists get the
// one fixed 404; a link's token presented as a key is no key, and a key
// presented as a link's token is no link (their hashes have other tags); a
// key past its expiry, or past the grant's credentials_until, by blue's time,
// is refused, and a wall clock set back gives it no more life; a new grant
// with a later credentials_until makes it work again.
func TestKeyFromGrant(t *testing.T) {
	w := startKeys(t)
	start := w.clock.Now()
	ok := func(what, k string) {
		t.Helper()
		if resp, body := w.keyStatus(t, keyPort, k, portRoute); resp.StatusCode != http.StatusOK || body != "from the service" {
			t.Fatalf("%s: %d %q", what, resp.StatusCode, body)
		}
	}
	refused := func(what, k string) {
		t.Helper()
		before := w.portSvc.count()
		resp, body := w.keyStatus(t, keyPort, k, portRoute)
		wantKeyRefusal(t, what, resp, body)
		if w.portSvc.count() != before {
			t.Fatalf("%s: the service was contacted", what)
		}
	}
	k := w.newKey(t, keyPort, 0)
	ok("a listed key", k.Key)
	if got := w.portSvc.last(t); got.header.Get(headerKey) != k.ID || got.header.Values(headerPayload) != nil {
		t.Fatalf("the service was told %v", got.header)
	}
	never, _ := key.NewSecret(rand.Reader)
	refused("a key never listed", never.Reveal())
	other := w.newKey(t, keySock, 0)
	refused("another name's key", other.Key)

	// The tags: a token listed as a link of the name with both ways in is no
	// key there, and a key listed there is no link.
	_, tok := w.makeLink(t, linkKey, link.DefaultOptions())
	before := w.portSvc.count()
	resp, body := w.keyStatus(t, linkKey, tok, sockRoute)
	if resp.StatusCode != http.StatusUnauthorized || body != wantNoSession || w.portSvc.count() != before {
		t.Fatalf("a link's token as a key: %d %q", resp.StatusCode, body)
	}
	both := w.newKey(t, linkKey, 0)
	if st := w.statusWith(t, linkKey, link.Path+"?t="+both.Key); st != http.StatusForbidden {
		t.Fatalf("a key as a link's token: %d", st)
	}
	if !logged(w.log, "request answered by blue", "status=403", "reason=unknown") {
		t.Fatal("a key as a link's token is not refused as unknown")
	}

	// Expiry by blue's time, and a clock set back.
	short := w.newKey(t, keyPort, time.Minute)
	ok("a key before its expiry", short.Key)
	w.clock.Advance(time.Minute + time.Second)
	refused("a key past its expiry", short.Key)
	w.clock.SetWall(start)
	refused("a key past its expiry, the wall clock set back", short.Key)
	ok("a key without an expiry", k.Key)

	// credentials_until.
	now := w.blueTime().Unix()
	w.sendAccepted(t, w.entries(), func(g *grant.Grant) { g.CredentialsUntil = now + 60 })
	ok("a key before credentials_until", k.Key)
	w.clock.Advance(61 * time.Second)
	refused("a key past credentials_until", k.Key)
	w.clock.SetWall(start)
	refused("a key past credentials_until, the wall clock set back", k.Key)
	w.sendAccepted(t, w.entries(), nil)
	ok("a key under a new grant's credentials_until", k.Key)

	w.dropKey(keyPort, k.ID)
	refused("a key the grant no longer lists", k.Key)
}

// pagePOST confirms token on host on a connection of its own and returns
// the answer.
func (f *fixture) pagePOST(t *testing.T, host, token string) (*http.Response, string) {
	t.Helper()
	rc := f.rawTo(t, host)
	rc.write(request("POST", host, link.Path, "t="+token))
	return rc.response("POST")
}

// Proves SPEC §6 ("Proposed for phase N"): a one-use link used once is
// refused for good: again under the grant that still lists it; after blue
// restarts; when a later grant lists the same hash again with other fields
// (another identifier, expiry, payload, first listed later); and when blue's
// links file is lost, every link listed before is refused as lost
// (links_from, in the memory and the report), while a link the next grant
// lists works.
func TestOneUseLinkStaysSpent(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	svc := &linkService{}
	srv := httptest.NewServer(svc)
	t.Cleanup(srv.Close)
	cfg := func(o *fixtureOpts) {
		o.config = func(c *Config) { c.OwnUID = selfUID; c.ReportSoon = 10 * time.Millisecond }
	}
	e := static(linkHost, grant.AccessRestricted, servicePort(t, srv))
	f := s.start(c, cfg)
	f.sendAccepted(t, []grant.Entry{e}, nil)
	made, tok := f.makeLink(t, linkHost, link.DefaultOptions())
	f.confirm(t, linkHost, tok)
	spent := func(fx *fixture, what, reason string) {
		t.Helper()
		if resp, body := fx.pagePOST(t, linkHost, tok); resp.StatusCode != http.StatusForbidden || body != wantUnusable || len(resp.Cookies()) != 0 {
			t.Fatalf("%s: %d %q", what, resp.StatusCode, body)
		}
		if !logged(fx.log, "request answered by blue", "status=403", "reason="+reason) {
			t.Fatalf("%s: not refused as %s", what, reason)
		}
	}
	spent(f, "used again", "spent")
	f.stop()

	g := s.start(c, cfg)
	g.serial = f.serial
	testutil.Eventually(t, within, "the stored grant served again", func() bool { return g.servingIs(linkHost) })
	spent(g, "after a restart", "spent")

	// The same hash listed again with other fields.
	now := g.blueTime().Unix()
	again := grant.Link{ID: strings.Repeat("e", 32), Hash: tokenOf(t, tok).Hash().Text(), Since: g.serial + 1,
		Expires: now + 7200, Uses: 1, Session: 600, Idle: 600, Payload: "another"}
	if again.ID == made.ID {
		t.Fatal("the same identifier")
	}
	g.creds.links = map[string][]grant.Link{linkHost: {again}}
	g.sendAccepted(t, []grant.Entry{e}, nil)
	spent(g, "listed again with other fields", "spent")
	g.stop()

	// The links file lost: every link listed before is lost.
	if err := os.Remove(filepath.Join(s.dir.Path(), linksFile)); err != nil {
		t.Fatal(err)
	}
	h := s.start(c, cfg)
	h.serial = g.serial
	testutil.Eventually(t, within, "the stored grant served again", func() bool { return h.servingIs(linkHost) })
	if m, err := readMemory(s.dir); err != nil || m.LinksFrom != g.serial+1 || m.LinksLost {
		t.Fatalf("the memory after the links file was lost: %+v %v", m, err)
	}
	if !logged(h.log, "no links file; links listed before the next grant are refused") || logged(h.log, "alarm raised") {
		t.Fatal("the lost file is not logged, or alarmed")
	}
	spent(h, "with the links file lost", "lost")
	h.waitReport("links_from in the report", func(r *grant.Report) bool { return r.LinksFrom == g.serial+1 })
	h.sendAccepted(t, []grant.Entry{e}, nil)
	_, fresh := h.makeLink(t, linkHost, link.DefaultOptions())
	if cookie := h.confirm(t, linkHost, fresh); cookie == "" {
		t.Fatal("a link listed after the loss gives no session")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a links file of another version
// is removed at start, logged once and alarmed never; links first listed
// before the next grant are refused (links_from past the stored grant's
// serial, in the memory and in the links file); and an empty file of this
// version takes its place. A links file that does not read raises the links alarm ("links
// unread") and is treated alike.
func TestLinksFileLostAtStart(t *testing.T) {
	for _, c := range []struct {
		name, content, log string
		alarm              bool
	}{
		{"another version", `{"version":1,"links":[],"sessions":[]}`, "links of an older version removed", false},
		{"not valid", "not a store", "the links file is not valid; links listed before the next grant are refused", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSameRed(t)
			clk := testutil.NewClock(time.Now())
			cfg := func(o *fixtureOpts) { o.config = func(c *Config) { c.OwnUID = selfUID } }
			f := s.start(clk, cfg)
			f.sendAccepted(t, []grant.Entry{static(linkHost, grant.AccessRestricted, 8080)}, nil)
			f.stop()
			if err := s.dir.Write(linksFile, []byte(c.content)); err != nil {
				t.Fatal(err)
			}
			g := s.start(clk, cfg)
			if g.log.count(c.log) != 1 || (raised(g.log, alarmLinks, linksUnread) == 1) != c.alarm {
				t.Fatalf("logged %d, alarmed %d: %q", g.log.count(c.log), raised(g.log, alarmLinks, linksUnread), g.log.all())
			}
			if m, err := readMemory(s.dir); err != nil || m.LinksFrom != f.serial+1 {
				t.Fatalf("the memory: %+v %v", m, err)
			}
			b, err := os.ReadFile(filepath.Join(s.dir.Path(), linksFile))
			if err != nil || string(b) != `{"version":3,"links_from":`+strconv.FormatInt(f.serial+1, 10)+`,"spent":[],"sessions":[]}` {
				t.Fatalf("the links file after start: %q %v", b, err)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a links file missing before blue
// has recorded any grant makes the first grant accepted refuse every link
// it lists (links_from past its serial), across a restart before it; a link
// first listed by a later grant works.
func TestLinksLostBeforeAnyGrant(t *testing.T) {
	s := newSameRed(t)
	if err := os.Remove(filepath.Join(s.dir.Path(), linksFile)); err != nil {
		t.Fatal(err)
	}
	c := testutil.NewClock(time.Now())
	cfg := func(o *fixtureOpts) { o.config = func(c *Config) { c.OwnUID = selfUID } }
	f := s.start(c, cfg)
	f.stop()
	if m, err := readMemory(s.dir); err != nil || !m.LinksLost || m.LinksFrom != 0 {
		t.Fatalf("the memory before any grant: %+v %v", m, err)
	}
	g := s.start(c, cfg)
	if m, err := readMemory(s.dir); err != nil || !m.LinksLost {
		t.Fatalf("the memory after a restart before any grant: %+v %v", m, err)
	}
	e := static(linkHost, grant.AccessRestricted, 8080)
	l, tok := mintLink(t, 1, g.blueTime().Unix(), link.DefaultOptions())
	g.creds.links = map[string][]grant.Link{linkHost: {l}}
	g.sendAccepted(t, []grant.Entry{e}, nil)
	if g.serial != 1 {
		t.Fatalf("serial %d", g.serial)
	}
	if m, err := readMemory(s.dir); err != nil || m.LinksLost || m.LinksFrom != 2 {
		t.Fatalf("the memory after the first grant: %+v %v", m, err)
	}
	if _, u := g.blue.impl.checkLink(mustName(t, linkHost), tokenOf(t, tok), g.blue.impl.timeNow()); u != link.Lost {
		t.Fatalf("a link of the first grant: %v", u)
	}
	_, fresh := g.makeLink(t, linkHost, link.DefaultOptions())
	if _, u := g.blue.impl.checkLink(mustName(t, linkHost), tokenOf(t, fresh), g.blue.impl.timeNow()); u != link.Usable {
		t.Fatalf("a link of the second grant: %v", u)
	}
}

// Proves SPEC §6 ("Proposed for phase N", N-29): the files of an earlier
// version that this one does not keep (the keys blue made itself, the
// mappings, the requests) are removed at start, with one log line each and
// no alarm, and none is logged again at the next start.
func TestOldFilesRemoved(t *testing.T) {
	s := newSameRed(t)
	for _, f := range []string{accessKeysFile, mappingsFile, requestsFile} {
		if err := s.dir.Write(f, []byte(`{"version":1}`)); err != nil {
			t.Fatal(err)
		}
	}
	f := s.start(testutil.NewClock(time.Now()), nil)
	if f.log.count("a file of an older version removed") != 3 || logged(f.log, "alarm raised") {
		t.Fatalf("%q", f.log.all())
	}
	for _, what := range []string{"keys", "mappings", "requests"} {
		if !logged(f.log, "a file of an older version removed", "file="+what) {
			t.Fatalf("no line for %s: %q", what, f.log.all())
		}
	}
	for _, name := range []string{accessKeysFile, mappingsFile, requestsFile} {
		if _, err := os.Stat(filepath.Join(s.dir.Path(), name)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s is still there: %v", name, err)
		}
	}
	f.stop()
	g := s.start(testutil.NewClock(time.Now()), nil)
	if g.log.count("a file of an older version removed") != 0 {
		t.Fatal("logged again with no file")
	}
}

// rawAnswer is a whole answer as a browser receives it, but its Date.
type rawAnswer struct {
	status int
	header http.Header
	body   string
	close  bool
}

// answerOf sends GET / to host on a connection of its own, with the
// session cookie if cookie is not empty, and returns the whole answer.
func (f *fixture) answerOf(t *testing.T, host, cookie string) rawAnswer {
	t.Helper()
	rc := f.rawTo(t, host)
	var cookies []string
	if cookie != "" {
		cookies = []string{cookie}
	}
	rc.write(request("GET", host, "/", "", cookies...))
	resp, body := rc.response("GET")
	resp.Header.Del("Date")
	return rawAnswer{resp.StatusCode, resp.Header, body, resp.Close}
}

// Proves SPEC §6 ("Proposed for phase N", V-7): a session at or after the
// grant's credentials_until, by blue's time, is answered byte for byte as a
// request with no session is, and a wall clock set back changes nothing; it
// is not ended, and a new grant with a later credentials_until serves it
// again.
func TestSessionPastCredentialsUntil(t *testing.T) {
	w := startLinks(t, nil)
	start := w.clock.Now()
	_, tok := w.newLink(t)
	cookie := w.confirm(t, linkHost, tok)
	now := w.blueTime().Unix()
	w.creds.mu.Lock()
	entries := w.creds.entries
	w.creds.mu.Unlock()
	w.sendAccepted(t, entries, func(g *grant.Grant) { g.CredentialsUntil = now + 60 })
	if a := w.answerOf(t, linkHost, cookie); a.status != http.StatusOK {
		t.Fatalf("before credentials_until: %d", a.status)
	}
	w.clock.Advance(61 * time.Second)
	none := w.answerOf(t, linkHost, "")
	past := w.answerOf(t, linkHost, cookie)
	if none.status != http.StatusUnauthorized || !reflect.DeepEqual(past, none) {
		t.Fatalf("past credentials_until: %+v; with no session: %+v", past, none)
	}
	w.clock.SetWall(start)
	if past := w.answerOf(t, linkHost, cookie); !reflect.DeepEqual(past, none) {
		t.Fatalf("past credentials_until, the wall clock set back: %+v", past)
	}
	w.sendAccepted(t, entries, nil)
	if a := w.answerOf(t, linkHost, cookie); a.status != http.StatusOK {
		t.Fatalf("under a new grant: %d", a.status)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a link is not confirmed at or
// after the grant's credentials_until, by blue's time (the word "ended"),
// whatever its own expiry.
func TestLinkPastCredentialsUntil(t *testing.T) {
	w := startLinks(t, nil)
	_, tok := w.newLink(t)
	now := w.blueTime().Unix()
	w.creds.mu.Lock()
	entries := w.creds.entries
	w.creds.mu.Unlock()
	w.sendAccepted(t, entries, func(g *grant.Grant) { g.CredentialsUntil = now + 60 })
	w.showPage(t, linkHost, tok)
	w.clock.Advance(61 * time.Second)
	if resp, body := w.pagePOST(t, linkHost, tok); resp.StatusCode != http.StatusForbidden || body != wantUnusable {
		t.Fatalf("past credentials_until: %d %q", resp.StatusCode, body)
	}
	if !logged(w.log, "request answered by blue", "status=403", "reason=ended") {
		t.Fatal("not refused as ended")
	}
}
