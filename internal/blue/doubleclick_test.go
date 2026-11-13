package blue

import (
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/link"
)

// steady is a steady clock for a handler under test, which the test moves.
type steady struct {
	mu  sync.Mutex
	now time.Time
}

func newSteady() *steady { return &steady{now: time.Unix(1_000_000, 0)} }

func (s *steady) Now() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func (s *steady) advance(d time.Duration) {
	s.mu.Lock()
	s.now = s.now.Add(d)
	s.mu.Unlock()
}

// realConfirmAfter leaves ConfirmAfter at its default, one second, which
// the other tests' fixtures shorten.
func realConfirmAfter(o *fixtureOpts) {
	prev := o.config
	o.config = func(c *Config) {
		prev(c)
		c.ConfirmAfter = 0
	}
}

// pagePost is the confirmation of token as the page's own button sends it.
func pagePost(token string) *http.Request {
	return handlerRequest("POST", linkHost, link.Path, "t="+token, nil,
		"Sec-Fetch-Site: same-origin", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: document",
		"Sec-Fetch-User: ?1", "Origin: null", "Content-Type: application/x-www-form-urlencoded")
}

func pageGet(token string) *http.Request {
	return handlerRequest("GET", linkHost, link.Path+"?t="+token, "", nil)
}

// wantPageAgain fails the test unless rec is the confirmation page, with no
// cookie, and the link's use was not counted.
func wantPageAgain(t *testing.T, w *linkWorld, rec *http.Response, body, token string) {
	t.Helper()
	if rec.StatusCode != http.StatusOK || body != wantConfirmation(token) {
		t.Fatalf("a confirmation too soon: %d %q; want the confirmation page", rec.StatusCode, body)
	}
	if v := rec.Header.Values("Set-Cookie"); v != nil {
		t.Fatalf("a confirmation too soon set a cookie: %d lines", len(v))
	}
	if l, _ := w.linkLives(t, mustName(t, linkHost), token, ""); !l {
		t.Fatal("a confirmation too soon used the link")
	}
}

// Proves SPEC §6 ("What protects a link and its session"): a confirmation
// counts only once the visitor has had the confirmation page for a second.
// A double-click whose first click sends the tab to the link and whose
// second lands on the page's button is not counted: blue shows the page
// again, uses nothing and sets no cookie. A visitor who reads the page and
// then presses confirms; one who keeps clicking faster than once a second
// never does; and a confirmation of a link whose page blue has not served
// is answered with the page first.
func TestConfirmOnlyAfterThePage(t *testing.T) {
	w := startLinks(t, realConfirmAfter)
	clock := newSteady()
	h := testHandler(w.fixture, clock.Now, nil)
	do := func(r *http.Request) (*http.Response, string) {
		rec, aborted := serve(h, r)
		if aborted {
			t.Fatal("aborted")
		}
		return rec.Result(), rec.Body.String()
	}

	// Proves SPEC §6: the page, then a confirmation at once: the page again, nothing used.
	_, token := w.newLink(t)
	if resp, _ := do(pageGet(token)); resp.StatusCode != http.StatusOK {
		t.Fatalf("the page: %d", resp.StatusCode)
	}
	clock.advance(250 * time.Millisecond)
	resp, body := do(pagePost(token))
	wantPageAgain(t, w, resp, body, token)
	// Proves SPEC §6: a second after the page was last served, the press counts.
	clock.advance(time.Second)
	if resp, _ := do(pagePost(token)); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Set-Cookie") == "" {
		t.Fatalf("a confirmation a second after the page: %d", resp.StatusCode)
	}

	// Proves SPEC §6: a confirmation of a link whose page was never served gets the page first.
	_, token = w.newLink(t)
	resp, body = do(pagePost(token))
	wantPageAgain(t, w, resp, body, token)
	clock.advance(time.Second)
	if resp, _ := do(pagePost(token)); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("a confirmation a second after the page it was shown: %d", resp.StatusCode)
	}

	// Proves SPEC §6: the length is ConfirmAfter, measured on the handler's steady clock.
	if h.fwd.lim.confirmAfter != time.Second {
		t.Fatalf("ConfirmAfter by default %v", h.fwd.lim.confirmAfter)
	}

	// Proves SPEC §6: presses faster than once a second never confirm.
	_, token = w.newLink(t)
	do(pageGet(token))
	for range 10 {
		clock.advance(999 * time.Millisecond)
		resp, body = do(pagePost(token))
		wantPageAgain(t, w, resp, body, token)
	}
}

// Proves SPEC §6: blue forgets when it served a link's page once the link
// is revoked, ended with every link of its name, or spent, so that what it
// remembers is bounded by the links that exist.
func TestPagesForgotten(t *testing.T) {
	w := startLinks(t, realConfirmAfter)
	clock := newSteady()
	h := testHandler(w.fixture, clock.Now, nil)
	p := w.blue.impl
	app := mustName(t, linkHost)
	remembered := func(token string) bool {
		p.lmu.Lock()
		defer p.lmu.Unlock()
		_, ok := p.pages[tokenOf(t, token).Hash()]
		return ok
	}
	shown := func(token string) {
		t.Helper()
		serve(h, pageGet(token))
		if !remembered(token) {
			t.Fatal("the page's time is not remembered")
		}
	}

	// Revoked.
	m, token := w.newLink(t)
	shown(token)
	if _, err := w.blue.RevokeLink(selfUID, app, link.ID(m.ID)); err != nil {
		t.Fatal(err)
	}
	if remembered(token) {
		t.Fatal("the page of a revoked link is remembered")
	}
	// Every link of the name revoked.
	_, token = w.newLink(t)
	shown(token)
	if _, err := w.blue.RevokeLinks(selfUID, app); err != nil {
		t.Fatal(err)
	}
	if remembered(token) {
		t.Fatal("the page of a link revoked with all of its name's is remembered")
	}
	// Spent by its one use.
	_, token = w.newLink(t)
	shown(token)
	clock.advance(time.Second)
	if rec, _ := serve(h, pagePost(token)); rec.Code != http.StatusSeeOther {
		t.Fatalf("the confirmation: %d", rec.Code)
	}
	if remembered(token) {
		t.Fatal("the page of a spent link is remembered")
	}
	// A link that cannot be used has no page, and nothing is remembered.
	serve(h, pageGet(token))
	if remembered(token) {
		t.Fatal("something is remembered of a spent link's page")
	}
}
