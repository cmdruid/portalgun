package blue

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// entriesWith returns a copy of entries with f applied to the entry of
// name; f may return false to leave that entry out.
func entriesWith(entries []grant.Entry, name string, f func(*grant.Entry) bool) []grant.Entry {
	var out []grant.Entry
	for _, e := range entries {
		if e.Account != nil {
			a := *e.Account
			e.Account = &a
		}
		if e.Name == name && !f(&e) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// sendAccepted signs a grant with entries, the credentials the fixture
// lists for them, the next serial and edit, sends it, and waits until blue
// has accepted it.
func (f *fixture) sendAccepted(t *testing.T, entries []grant.Entry, edit func(*grant.Grant)) {
	t.Helper()
	f.sendGrantWith(entries, edit)
	f.waitAccepted()
}

// tokenOf reads a token from its characters.
func tokenOf(t *testing.T, s string) link.Token {
	t.Helper()
	tok, ok := link.TokenFromQuery("t=" + s)
	if !ok {
		t.Fatal("not a token")
	}
	return tok
}

// linkLives reports whether, by the grant in force and blue's store, tok is
// a usable link of name and cookie a live session of it that the grant
// keeps.
func (f *fixture) linkLives(t *testing.T, name names.Name, tok, cookie string) (linkOK, sessionOK bool) {
	t.Helper()
	p := f.blue.impl
	now := p.timeNow()
	_, u := p.checkLink(name, tokenOf(t, tok), now)
	return u == link.Usable, p.sessionLive(name, cookie, now)
}

// useOf returns the report's row for the link id, and whether it has one.
func useOf(r *grant.Report, id string) (grant.LinkUse, bool) {
	for _, u := range r.Links {
		if u.ID == id {
			return u, true
		}
	}
	return grant.LinkUse{}, false
}

// Proves SPEC §6 ("Proposed for phase N"): when a grant is accepted in which
// a link name is gone, is no longer a link name, has another mode, leads to
// another port, or no longer lists a session's link, the sessions it no
// longer keeps end: the cookie is no session, and the session's open
// WebSocket and streamed answer end; a link the grant still lists stays
// usable, and one it no longer lists is not. A change of the grant's serial
// and dates, or of another name's entry, ends nothing.
func TestGrantEndsLinks(t *testing.T) {
	keep := func(*grant.Entry) bool { return true }
	rows := []struct {
		name       string
		to         func(*grant.Entry) bool // the name's entry under grant 2
		other      func(*grant.Entry) bool // b.example.test's entry under grant 2
		edit       func(*grant.Grant)      // grant 2 itself
		port       bool                    // grant 2 moves the name to the second service
		dropUsed   bool                    // grant 2 no longer lists the link of the session
		dropUnused bool                    // grant 2 no longer lists the link left unused
		ends       bool                    // the session ends
		linkLives  bool                    // the unused link is still usable
	}{
		// Proves SPEC §6 ("Proposed for phase N"): a link name gone from the grant loses its sessions and links.
		{name: "name gone", to: func(*grant.Entry) bool { return false }, ends: true},
		// Proves SPEC §6 ("Proposed for phase N"): a name whose mode changes from link to open loses its sessions and links.
		{name: "mode link to open", to: func(e *grant.Entry) bool { e.Mode, e.Generation, e.Account = grant.ModeOpen, 0, nil; return true }, ends: true},
		// Proves SPEC §6 ("Proposed for phase N"): a session ends when its name's mode changes, though its link is still listed.
		{name: "mode link to link,key", to: func(e *grant.Entry) bool {
			e.Mode, e.KeyGeneration = grant.ModeLinkKey, 1
			e.Route = &grant.Route{Path: "/k", Methods: []string{"POST"}}
			return true
		}, ends: true, linkLives: true},
		// Proves SPEC §6 ("Proposed for phase N"): a session ends when its name's destination changes.
		{name: "port changed", to: keep, port: true, ends: true, linkLives: true},
		// Proves SPEC §6 ("Proposed for phase N"): a session ends when the grant no longer lists its link.
		{name: "session's link no longer listed", to: keep, dropUsed: true, ends: true, linkLives: true},
		// Proves SPEC §6 ("Proposed for phase N"): a link the grant no longer lists is not usable; another link's session stays.
		{name: "unused link no longer listed", to: keep, dropUnused: true},
		// Proves SPEC §6: a change of the grant's serial and dates alone ends nothing.
		{name: "serial and dates", to: keep, edit: func(g *grant.Grant) { g.Signed--; g.Expires += 3600 }, linkLives: true},
		// Proves SPEC §6: a change to another name's entry ends none of this name's sessions.
		{name: "another name", to: keep, other: func(e *grant.Entry) bool { e.Account = nil; return true }, linkLives: true},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			w := startLife(t, nil)
			app := mustName(t, linkHost)
			srv2 := httptest.NewServer(w.drip)
			t.Cleanup(srv2.Close)
			unusedLink, unused := w.makeLink(t, linkHost, link.DefaultOptions())
			usedLink, used := w.makeLink(t, linkHost, link.DefaultOptions())
			cookie := w.confirm(t, linkHost, used)
			o := w.open(t, linkHost, cookie)
			w.waitReport("one session", func(rep *grant.Report) bool {
				u, ok := useOf(rep, usedLink.ID)
				return ok && u.Used == 1 && u.Sessions == 1
			})

			next := entriesWith(w.entries, linkHost, func(e *grant.Entry) bool {
				if r.port {
					e.Port = servicePort(t, srv2)
				}
				return r.to(e)
			})
			if r.other != nil {
				next = entriesWith(next, linkHostB, r.other)
			}
			w.creds.mu.Lock()
			for _, l := range []struct {
				drop bool
				id   string
			}{{r.dropUsed, usedLink.ID}, {r.dropUnused, unusedLink.ID}} {
				if l.drop {
					ls := w.creds.links[linkHost]
					for i := range ls {
						if ls[i].ID == l.id {
							w.creds.links[linkHost] = append(ls[:i:i], ls[i+1:]...)
							break
						}
					}
				}
			}
			w.creds.mu.Unlock()
			w.sendAccepted(t, next, r.edit)

			linkOK, sessOK := w.linkLives(t, app, unused, cookie)
			if linkOK != r.linkLives || sessOK == r.ends {
				t.Fatalf("after the change: link usable %v, session live %v", linkOK, sessOK)
			}
			if r.ends {
				o.closed(t, w)
				w.waitReport("the session gone from the report", func(rep *grant.Report) bool {
					u, ok := useOf(rep, usedLink.ID)
					return !ok || u.Sessions == 0
				})
				if !logged(w.log, "sessions ended", "reason=the grant no longer keeps them", "sessions=1") {
					t.Fatal("the ending is not logged")
				}
				if e, ok := lookupServed(w.blue.impl.inForce(), app); ok && e.Mode.HasLink() {
					if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusUnauthorized {
						t.Fatalf("the cookie after the change: %d", s)
					}
				}
				return
			}
			if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
				t.Fatalf("the cookie after the change: %d", s)
			}
			wantPage := http.StatusForbidden
			if r.linkLives {
				wantPage = http.StatusOK
			}
			if s := w.statusWith(t, linkHost, link.Path+"?t="+unused, ""); s != wantPage {
				t.Fatalf("the unused token after the change: %d", s)
			}
			wsEchoes(t, o.ws)
			if logged(w.log, "sessions ended") {
				t.Fatal("an ending was logged")
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a name closed and opened again
// starts with no session and no link: the admin's close takes its links out
// of the grant, so the old cookie and the old token give nothing, and a link
// made after it returns works.
func TestReturningNameHasNoLinks(t *testing.T) {
	w := startLife(t, nil)
	app := mustName(t, linkHost)
	_, unused := w.makeLink(t, linkHost, link.DefaultOptions())
	_, used := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, used)
	w.forgetLinks(linkHost)
	w.sendAccepted(t, entriesWith(w.entries, linkHost, func(*grant.Entry) bool { return false }), nil)
	w.sendAccepted(t, w.entries, nil)
	w.waitServing(linkHost, linkHostB, openHost)
	if l, s := w.linkLives(t, app, unused, cookie); l || s {
		t.Fatalf("after the name returned: link usable %v, session live %v", l, s)
	}
	if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusUnauthorized {
		t.Fatalf("the old cookie: %d", s)
	}
	_, fresh := w.makeLink(t, linkHost, link.DefaultOptions())
	c := w.confirm(t, linkHost, fresh)
	if s := w.statusWith(t, linkHost, "/", c); s != http.StatusOK {
		t.Fatalf("a link made after the name returned: %d", s)
	}
}

// Proves SPEC §6 ("Before phase B is built", item 9, as changed by the owner
// on 2026-11-14): when the endings a grant makes cannot be saved, the grant
// is accepted all the same and is in force, nothing is refused, the links
// and sessions it ends are ended at once in memory (the token and the
// cookie no longer work, the session's WebSocket is closed), the links
// alarm is raised once, and a second such grant raises it no more; once
// saving works the periodic pass saves the endings.
func TestGrantEndingsNotSaved(t *testing.T) {
	var failing atomic.Bool
	// The periodic pass is held back, so that only the acceptance itself
	// ends the session and closes what it has open; the test runs the pass.
	w := startLife(t, func(o *fixtureOpts) {
		failingLinks(&failing)(o)
		also(func(c *Config) { c.LinksEvery = time.Hour })(o)
	})
	app := mustName(t, linkHost)
	_, unused := w.makeLink(t, linkHost, link.DefaultOptions())
	_, used := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, used)
	o := w.open(t, linkHost, cookie)
	before := w.blue.Status()

	failing.Store(true)
	w.forgetLinks(linkHost)
	for range 2 {
		w.sendAccepted(t, w.entries, nil)
	}
	s := w.blue.Status()
	if s.Refused != before.Refused || s.LastRefusal != nil {
		t.Fatalf("after the grants: refused %d, last refusal %+v", s.Refused, s.LastRefusal)
	}
	if g := w.blue.impl.inForce(); g == nil || g.Serial != w.serial {
		t.Fatal("the new grant is not in force")
	}
	if l, sess := w.linkLives(t, app, unused, cookie); l || sess {
		t.Fatalf("after the grant: link usable %v, session live %v", l, sess)
	}
	if st := w.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Fatalf("the session after the grant: %d", st)
	}
	o.closed(t, w)
	if n := raised(w.log, alarmLinks, linksUnsaved); n != 1 {
		t.Fatalf("the links alarm raised %d times; want 1", n)
	}
	// The grant itself was recorded: only the links were not saved.
	if raised(w.log, alarmMemory, memoryUnsaved) != 0 {
		t.Fatal("a recorded grant alarmed as unsaved")
	}

	// The ending is in the store in memory, not yet saved; once saving
	// works, the periodic pass saves it.
	p := w.blue.impl
	p.lmu.Lock()
	left := p.links.Clone().EndOthers(p.indexFor(p.inForce()).served)
	p.lmu.Unlock()
	if len(left) != 0 {
		t.Fatalf("the store still holds sessions %v", left)
	}
	if err := p.linksPass(); err == nil {
		t.Fatal("the pass saved while saving fails")
	}
	failing.Store(false)
	if err := p.linksPass(); err != nil {
		t.Fatalf("the pass once saving works: %v", err)
	}
}

// Proves SPEC §6: the endings a grant makes are compared with the grant
// last accepted, after a restart the stored one: a link and a session made
// under grant 1, blue stopped and started again, then grant 2, which no
// longer lists the link, ends them.
func TestGrantEndsLinksAcrossRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	ws := newWSService()
	svc := httptest.NewServer(ws)
	t.Cleanup(svc.Close)
	cfg := func(o *fixtureOpts) { o.config = func(c *Config) { c.OwnUID = selfUID } }
	e := static(linkHost, grant.ModeLink, servicePort(t, svc))
	f := s.start(c, cfg)
	f.sendGrant(e)
	f.waitServing(linkHost)
	_, unused := f.makeLink(t, linkHost, link.DefaultOptions())
	_, used := f.makeLink(t, linkHost, link.DefaultOptions())
	cookie := f.confirm(t, linkHost, used)
	f.stop()

	g := s.start(c, cfg)
	g.serial = f.serial
	testutil.Eventually(t, within, "the stored grant served again", func() bool { return g.servingIs(linkHost) })
	app := mustName(t, linkHost)
	if l, sess := g.linkLives(t, app, unused, cookie); !l || !sess {
		t.Fatalf("after the restart: link usable %v, session live %v", l, sess)
	}
	g.sendAccepted(t, []grant.Entry{e}, nil)
	if l, sess := g.linkLives(t, app, unused, cookie); l || sess {
		t.Fatalf("after grant 2: link usable %v, session live %v", l, sess)
	}
	if st := g.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Fatalf("the cookie after grant 2: %d", st)
	}
}

// Proves SPEC §6 ("Proposed for phase N", V-7): sessions are judged against
// the stored grant at start: a links file that holds, beside a session the
// stored grant keeps, sessions of names it does not serve as link names and
// of a link it does not list, has those ended at start and the ending saved;
// the kept one stays.
func TestStartEndsLinksTheGrantDoesNotServe(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	cfg := func(o *fixtureOpts) { o.config = func(c *Config) { c.OwnUID = selfUID } }
	f := s.start(c, cfg)
	f.sendGrant(static(linkHost, grant.ModeLink, 8080))
	f.waitServing(linkHost)
	kept, token := f.makeLink(t, linkHost, link.DefaultOptions())
	f.showPage(t, linkHost, token)
	keptCookie := f.confirm(t, linkHost, token)
	f.stop()

	// Sessions the stored grant does not keep, added to the links file.
	path := filepath.Join(s.dir.Path(), linksFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	store, err := link.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	now := c.Now()
	w := link.Window{CredentialsUntil: now.Add(time.Hour).Unix()}
	place := link.Place{Mode: grant.ModeLink, Port: 8080}
	stray := map[string]string{}
	for i, n := range []string{"stray.example.test", openHost, linkHost} {
		tok, err := link.NewToken(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		l := &link.Listed{ID: link.ID(strings.Repeat(string(rune('1'+i)), 32)), Since: 1, Expires: now.Add(time.Hour).Unix(), Uses: 1,
			Session: time.Hour, Idle: time.Hour, Place: place}
		_, cookie, _, err := store.Confirm(mustName(t, n), tok, l, w, now, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		stray[n] = cookie
	}
	data, err := store.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.dir.Write(linksFile, data); err != nil {
		t.Fatal(err)
	}

	g := s.start(c, cfg)
	g.serial = f.serial
	if !logged(g.log, "sessions ended: the stored grant does not keep them", "sessions=3", "saved=true") {
		t.Fatalf("the endings at start are not logged: %q", g.log.all())
	}
	b, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := link.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	for n, cookie := range stray {
		if _, ok := saved.Lookup(mustName(t, n), cookie, c.Now()); ok {
			t.Errorf("the links file after start holds the session of %s", n)
		}
	}
	if _, ok := saved.Lookup(mustName(t, linkHost), keptCookie, c.Now()); !ok {
		t.Fatal("the links file after start lost the kept session")
	}
	if got := saved.LiveByLink(c.Now()); len(got) != 1 || got[link.ID(kept.ID)] != 1 {
		t.Fatalf("the sessions after start: %v", got)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the rule of which sessions a
// grant keeps, by itself: the session's name is a link name of the grant,
// leading to the same mode and destination and listing the session's link;
// and the grant in force keeps a session only before its credentials_until,
// by blue's time.
func TestSessionsKeptByGrant(t *testing.T) {
	l := grant.Link{ID: strings.Repeat("a", 32), Hash: tokenOf(t, strings.Repeat("A", link.SecretLen)).Hash().Text(),
		Since: 1, Expires: 50, Uses: 1, Session: 60, Idle: 60}
	mk := func(edit func(*grant.Entry)) *grant.Grant {
		e := static(linkHost, grant.ModeLink, 8080)
		e.Links = []grant.Link{l}
		if edit != nil {
			edit(&e)
		}
		return &grant.Grant{Serial: 1, Signed: 1, Expires: 200, CredentialsUntil: 100, Entries: []grant.Entry{e, static(openHost, grant.ModeOpen, 8081)}}
	}
	app := mustName(t, linkHost)
	sess := link.Session{ID: link.ID(strings.Repeat("b", 32)), Link: link.ID(l.ID), Name: app, Place: link.Place{Mode: grant.ModeLink, Port: 8080}}
	for _, c := range []struct {
		name string
		g    *grant.Grant
		now  int64
		want bool
	}{
		{"kept", mk(nil), 99, true},
		{"at credentials_until", mk(nil), 100, false},
		{"no grant", nil, 1, false},
		{"another port", mk(func(e *grant.Entry) { e.Port = 9 }), 1, false},
		{"a socket", mk(func(e *grant.Entry) { e.Port, e.Socket = 0, "/run/a/a.sock" }), 1, false},
		{"another mode", mk(func(e *grant.Entry) { e.Mode = grant.ModeLinkKey }), 1, false},
		{"open", mk(func(e *grant.Entry) { e.Mode, e.Links = grant.ModeOpen, nil }), 1, false},
		{"link not listed", mk(func(e *grant.Entry) { e.Links = nil }), 1, false},
		{"another link listed", mk(func(e *grant.Entry) { e.Links[0].ID = strings.Repeat("c", 32) }), 1, false},
		{"another name", mk(func(e *grant.Entry) { e.Name = "other.example.test" }), 1, false},
		{"the account changed", mk(func(e *grant.Entry) { e.Account = &grant.Account{Name: "x", UID: 7} }), 1, true},
	} {
		if got := indexOf(c.g).keeps(sess, c.now); got != c.want {
			t.Errorf("%s: %v; want %v", c.name, got, c.want)
		}
	}
}
