package blue

import (
	"crypto/rand"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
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

// sendAccepted signs a grant with entries, the next serial and edit, sends
// it, and waits until blue has accepted it.
func (f *fixture) sendAccepted(t *testing.T, entries []grant.Entry, edit func(*grant.Grant)) {
	t.Helper()
	f.serial++
	f.sendEnvelope(grantFor(t, f.admin, f.keys.Portal, f.serial, entries, edit))
	serial := f.serial
	testutil.Eventually(t, within, "the grant accepted", func() bool { return f.blue.Status().Grant.Serial == serial })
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

// linkLives reports whether, in blue's store, tok is a usable link of name
// and cookie a live session of it.
func (f *fixture) linkLives(t *testing.T, name names.Name, tok, cookie string) (linkOK, sessionOK bool) {
	t.Helper()
	p := f.blue.impl
	now := p.timeNow()
	_, u := p.checkLink(name, tokenOf(t, tok), now)
	return u == link.Usable, p.sessionLive(name, cookie, now)
}

// countsOf returns the report's counts for name, and whether it has any.
func countsOf(r *grant.Report, name string) (grant.LinkCount, bool) {
	for _, c := range r.Links {
		if c.Name == name {
			return c, true
		}
	}
	return grant.LinkCount{}, false
}

// Proves SPEC §6 ("a change to the name ends its links"): when a grant is
// accepted in which a link name is gone, or no longer a link entry, or its
// account (present or absent, name or number) or its generation differs,
// every link and session of the name ends: the token is unusable, the
// cookie is no session, the session's open WebSocket and streamed answer
// end, and the report's counts drop. A change of the port, of the grant's
// serial and dates, or of another name's entry ends nothing.
func TestGrantEndsLinks(t *testing.T) {
	type change struct {
		name  string
		from  func(*grant.Entry) bool // the name's entry under grant 1
		to    func(*grant.Entry) bool // and under grant 2
		other func(*grant.Entry) bool // b.example.test's entry under grant 2
		edit  func(*grant.Grant)      // grant 2 itself
		ends  bool
		port  bool // grant 2 moves the name to the second service
	}
	keep := func(*grant.Entry) bool { return true }
	rows := []change{
		// Proves SPEC §6: a link name gone from the grant loses its links.
		{name: "name gone", to: func(*grant.Entry) bool { return false }, ends: true},
		// Proves SPEC §6: a name whose mode changes from link to open loses its links.
		{name: "mode link to open", to: func(e *grant.Entry) bool { e.Mode, e.Generation, e.Account = grant.ModeOpen, 0, nil; return true }, ends: true},
		// Proves SPEC §6: a change of the account's name ends the links.
		{name: "account name", to: func(e *grant.Entry) bool { e.Account.Name = "newcomer"; return true }, ends: true},
		// Proves SPEC §6: a change of the account's number ends the links.
		{name: "account number", to: func(e *grant.Entry) bool { e.Account.UID = 1005; return true }, ends: true},
		// Proves SPEC §6: an account removed ends the links.
		{name: "account removed", to: func(e *grant.Entry) bool { e.Account = nil; return true }, ends: true},
		// Proves SPEC §6: an account added ends the links.
		{name: "account added", from: func(e *grant.Entry) bool { e.Account = nil; return true }, to: func(e *grant.Entry) bool { e.Account = &grant.Account{Name: "svc", UID: ownerUID}; return true }, ends: true},
		// Proves SPEC §6: a raised generation ends the links (portalgun link revoke --all).
		{name: "generation raised", to: func(e *grant.Entry) bool { e.Generation = 2; return true }, ends: true},
		// Proves SPEC §6: a generation that differs, lower too, ends the links.
		{name: "generation lowered", from: func(e *grant.Entry) bool { e.Generation = 3; return true }, to: func(e *grant.Entry) bool { e.Generation = 2; return true }, ends: true},
		// Proves SPEC §6: a change of the port alone ends no link.
		{name: "port changed", to: keep, port: true},
		// Proves SPEC §6: a change of the grant's serial and dates alone ends no link.
		{name: "serial and dates", to: keep, edit: func(g *grant.Grant) { g.Signed--; g.Expires += 3600 }},
		// Proves SPEC §6: a change to another name's entry ends none of this name's links.
		{name: "another name", to: keep, other: func(e *grant.Entry) bool { e.Generation = 5; e.Account = nil; return true }},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			w := startLife(t, nil)
			app := mustName(t, linkHost)
			srv2 := httptest.NewServer(w.drip)
			t.Cleanup(srv2.Close)
			first := w.entries
			if r.from != nil {
				first = entriesWith(w.entries, linkHost, r.from)
				w.sendAccepted(t, first, nil)
			}
			_, unused := w.makeLink(t, linkHost, link.DefaultOptions())
			_, used := w.makeLink(t, linkHost, link.DefaultOptions())
			cookie := w.confirm(t, linkHost, used)
			o := w.open(t, linkHost, cookie)
			w.waitReport("one link and one session", func(rep *grant.Report) bool {
				c, ok := countsOf(rep, linkHost)
				return ok && c.Links == 1 && c.Sessions == 1
			})

			next := entriesWith(first, linkHost, func(e *grant.Entry) bool {
				if r.port {
					e.Port = servicePort(t, srv2)
				}
				return r.to(e)
			})
			if r.other != nil {
				next = entriesWith(next, linkHostB, r.other)
			}
			w.sendAccepted(t, next, r.edit)

			linkOK, sessOK := w.linkLives(t, app, unused, cookie)
			if r.ends {
				if linkOK || sessOK {
					t.Fatalf("after the change: link usable %v, session live %v", linkOK, sessOK)
				}
				o.closed(t, w)
				w.waitReport("the counts dropped", func(rep *grant.Report) bool {
					c, ok := countsOf(rep, linkHost)
					return !ok || c.Links == 0 && c.Sessions == 0
				})
				if !logged(w.log, "links ended: the name's entry changed", "name="+linkHost) {
					t.Fatal("the ending is not logged")
				}
				if e, ok := lookupServed(w.blue.impl.grant.Load(), app); ok && e.Mode == grant.ModeLink {
					if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusUnauthorized {
						t.Fatalf("the cookie after the change: %d", s)
					}
					if s := w.statusWith(t, linkHost, link.Path+"?t="+unused, ""); s != http.StatusForbidden {
						t.Fatalf("the token after the change: %d", s)
					}
				}
				return
			}
			if !linkOK || !sessOK {
				t.Fatalf("after a change that ends nothing: link usable %v, session live %v", linkOK, sessOK)
			}
			if s := w.statusWith(t, linkHost, "/", cookie); s != http.StatusOK {
				t.Fatalf("the cookie after the change: %d", s)
			}
			if s := w.statusWith(t, linkHost, link.Path+"?t="+unused, ""); s != http.StatusOK {
				t.Fatalf("the token after the change: %d", s)
			}
			if !r.port {
				// The connections stay too; a change of port closes them by
				// the rule for open connections (SPEC §5), not this one.
				wsEchoes(t, o.ws)
			}
			if logged(w.log, "links ended") {
				t.Fatal("an ending was logged")
			}
		})
	}
}

// Proves SPEC §6: a name that returns starts with no links: dropped in one
// grant and restored unchanged in the next, its old link and session are
// dead, and a link made after it returns works.
func TestReturningNameHasNoLinks(t *testing.T) {
	w := startLife(t, nil)
	app := mustName(t, linkHost)
	_, unused := w.makeLink(t, linkHost, link.DefaultOptions())
	_, used := w.makeLink(t, linkHost, link.DefaultOptions())
	cookie := w.confirm(t, linkHost, used)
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
	raisedGen := entriesWith(w.entries, linkHost, func(e *grant.Entry) bool { e.Generation = 2; return true })
	for range 2 {
		w.sendAccepted(t, raisedGen, nil)
	}
	s := w.blue.Status()
	if s.Refused != before.Refused || s.LastRefusal != nil {
		t.Fatalf("after the grants: refused %d, last refusal %+v", s.Refused, s.LastRefusal)
	}
	if e, ok := lookupServed(w.blue.impl.inForce(), app); !ok || e.Generation != 2 {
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
	_, left := p.links.Clone().EndOthers(linkEntries(p.inForce()))
	p.lmu.Unlock()
	if len(left) != 0 {
		t.Fatalf("the store still holds links of %v", left)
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
// last accepted, after a restart the stored one: links made under grant 1,
// blue stopped and started again, then grant 2 with the generation raised
// ends them.
func TestGrantEndsLinksAcrossRestart(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	ws := newWSService()
	svc := httptest.NewServer(ws)
	t.Cleanup(svc.Close)
	cfg := func(o *fixtureOpts) { o.config = func(c *Config) { c.UID = func() uint32 { return selfUID } } }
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
	e.Generation = 2
	g.sendAccepted(t, []grant.Entry{e}, nil)
	if l, sess := g.linkLives(t, app, unused, cookie); l || sess {
		t.Fatalf("after grant 2: link usable %v, session live %v", l, sess)
	}
	if st := g.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Fatalf("the cookie after grant 2: %d", st)
	}
}

// Proves SPEC §6: at start, the links and sessions of every name that the
// stored grant does not serve as a link name are ended, and the ending is
// saved; those of a name it does serve stay.
func TestStartEndsLinksTheGrantDoesNotServe(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	cfg := func(o *fixtureOpts) { o.config = func(c *Config) { c.UID = func() uint32 { return selfUID } } }
	f := s.start(c, cfg)
	f.sendGrant(static(linkHost, grant.ModeLink, 8080))
	f.waitServing(linkHost)
	kept, _ := f.makeLink(t, linkHost, link.DefaultOptions())
	f.stop()

	// A links file that holds, beside the served name's link, links and a
	// session of two names the stored grant does not serve as link names.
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
	rnd := rand.Reader
	strayLink, strayTok := "", link.Token{}
	for _, n := range []string{"stray.example.test", openHost} {
		tok, l, err := store.NewLink(mustName(t, n), link.Entry{Generation: 1}, link.DefaultOptions(), now, rnd)
		if err != nil {
			t.Fatal(err)
		}
		strayLink, strayTok = string(l.ID), tok
	}
	if _, _, _, err := store.Confirm(mustName(t, openHost), strayTok, now, rnd); err != nil {
		t.Fatal(err)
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
	if !logged(g.log, "links ended: the name is not a link name of the stored grant", "name=stray.example.test", "saved=true") ||
		!logged(g.log, "links ended: the name is not a link name of the stored grant", "name="+openHost, "saved=true") {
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
	if got := saved.Names(); !slices.Equal(got, []names.Name{mustName(t, linkHost)}) {
		t.Fatalf("the links file after start names %v", got)
	}
	if strings.Contains(string(b), strayLink) || !strings.Contains(string(b), kept.ID) {
		t.Fatal("the links file after start holds the stray link, or lost the served one")
	}
}

// Proves SPEC §6: the rule of which links a grant keeps, by itself: the
// table of each name it serves as a static link entry with its generation
// and account; nothing by time. Two grants end a name's links exactly when
// their tables differ for it.
func TestLinkEntries(t *testing.T) {
	a, b := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	mk := func(edit func(*grant.Entry)) *grant.Grant {
		ea := static("a.example.test", grant.ModeLink, 8080)
		ea.Account = &grant.Account{Name: "svc", UID: 1001}
		eb := static("b.example.test", grant.ModeLink, 8081)
		if edit != nil {
			edit(&ea)
		}
		return &grant.Grant{Serial: 1, Signed: 1, Expires: 2, Entries: []grant.Entry{ea, eb}}
	}
	base := mk(nil)
	if got, want := linkEntries(base), map[names.Name]link.Entry{a: {Generation: 1, Account: "svc", UID: 1001}, b: {Generation: 1}}; !maps.Equal(got, want) {
		t.Fatalf("the table %v; want %v", got, want)
	}
	for _, c := range []struct {
		name string
		old  *grant.Grant
		next *grant.Grant
		want []names.Name
	}{
		// Proves SPEC §6: the same entries end nothing.
		{"same", base, mk(nil), nil},
		// Proves SPEC §6: an expired grant is compared all the same: nothing by time.
		{"dates", base, &grant.Grant{Serial: 9, Signed: 100, Expires: 101, Entries: base.Entries}, nil},
		// Proves SPEC §6: a port changed ends nothing.
		{"port", base, mk(func(e *grant.Entry) { e.Port = 9 }), nil},
		// Proves SPEC §6: a raised generation ends the name.
		{"generation", base, mk(func(e *grant.Entry) { e.Generation = 2 }), []names.Name{a}},
		// Proves SPEC §6: an account's number changed ends the name.
		{"uid", base, mk(func(e *grant.Entry) { e.Account.UID = 7 }), []names.Name{a}},
		// Proves SPEC §6: an account's name changed ends the name.
		{"account name", base, mk(func(e *grant.Entry) { e.Account.Name = "newcomer" }), []names.Name{a}},
		// Proves SPEC §6: an account removed ends the name.
		{"no account", base, mk(func(e *grant.Entry) { e.Account = nil }), []names.Name{a}},
		// Proves SPEC §6: a static entry that becomes a fixed one takes the wildcard's account (here none), and ends the name.
		// A format-1 fixed entry has no account of its own (the grant refuses one), so the row drops it;
		// the table does not record the kind, only generation and owner (TestUnlistedKeepsKeysAndLinks).
		{"fixed", base, mk(func(e *grant.Entry) { e.Kind, e.Account = grant.KindFixed, nil }), []names.Name{a}},
		// Proves SPEC §6: a name that becomes open ends.
		{"now open", base, mk(func(e *grant.Entry) { e.Mode, e.Generation, e.Account = grant.ModeOpen, 0, nil }), []names.Name{a}},
		// Proves SPEC §6: with no grant after, every name ends.
		{"no next", base, nil, []names.Name{a, b}},
	} {
		// A store of links made under old's entries, judged by next's.
		s := link.NewStore()
		for n, e := range linkEntries(c.old) {
			if _, _, err := s.NewLink(n, e, link.DefaultOptions(), time.Unix(1, 0), rand.Reader); err != nil {
				t.Fatal(err)
			}
		}
		if _, got := s.EndOthers(linkEntries(c.next)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
