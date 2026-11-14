package blue

import (
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// restoredLinks makes a link left unused and a session of another under
// first, keeps a copy of the links file, has the grant next accepted, which
// must end them, stops blue, puts the copy back as a partial restore would,
// and starts blue again on its state. It returns the restarted blue, the
// unused link's token and the session's cookie.
func restoredLinks(t *testing.T, first, next grant.Entry) (*fixture, string, string) {
	t.Helper()
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	svc := httptest.NewServer(newWSService())
	t.Cleanup(svc.Close)
	port := servicePort(t, svc)
	first.Port, next.Port = port, port
	// The service runs in this test's account; the kernel is played so that
	// it is the account the grant in force names, first's and then next's.
	var owner atomic.Uint32
	ownerOf := func(e grant.Entry) uint32 {
		if e.Account != nil {
			return e.Account.UID
		}
		return uint32(os.Getuid())
	}
	owner.Store(ownerOf(first))
	cfg := func(o *fixtureOpts) {
		o.config = func(c *Config) {
			c.UID = func() uint32 { return selfUID }
			c.PeerOf = func(l, r netip.AddrPort) (Peer, error) { return ownedPorts(map[int]uint32{port: owner.Load()})(l, r) }
		}
	}
	f := s.start(c, cfg)
	f.sendAccepted(t, []grant.Entry{first}, nil)
	f.waitServing(linkHost)
	_, unused := f.makeLink(t, linkHost, link.DefaultOptions())
	_, used := f.makeLink(t, linkHost, link.DefaultOptions())
	cookie := f.confirm(t, linkHost, used)
	path := filepath.Join(s.dir.Path(), linksFile)
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	owner.Store(ownerOf(next))
	f.sendAccepted(t, []grant.Entry{next}, nil)
	app := mustName(t, linkHost)
	if l, sess := f.linkLives(t, app, unused, cookie); l || sess {
		t.Fatalf("the grant did not end them: link usable %v, session live %v", l, sess)
	}
	f.stop()
	if err := os.WriteFile(path, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	g := s.start(c, cfg)
	g.serial = f.serial
	testutil.Eventually(t, within, "the stored grant served again", func() bool { return g.servingIs(linkHost) })
	return g, unused, cookie
}

// Proves SPEC §6 ("a change to the name ends its links"): a links file
// older than the stored grant (links made under generation 1, put back after
// a grant at generation 2 ended them) brings back no link and no session.
func TestOlderLinksFileGenerationEndsLinks(t *testing.T) {
	e := static(linkHost, grant.ModeLink, 0)
	next := e
	next.Generation = 2
	g, unused, cookie := restoredLinks(t, e, next)
	app := mustName(t, linkHost)
	if l, sess := g.linkLives(t, app, unused, cookie); l || sess {
		t.Errorf("after the restore: link usable %v, session live %v", l, sess)
	}
	if st := g.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Errorf("the restored cookie: %d; want 401", st)
	}
	if st := g.statusWith(t, linkHost, link.Path+"?t="+unused); st != http.StatusForbidden {
		t.Errorf("the restored link: %d; want 403", st)
	}
}

// Proves SPEC §6 ("a change to the name ends its links"): a links file
// older than the stored grant whose account differs (links made under
// svc:1001, put back after a grant naming other:1002 ended them) brings back
// no link and no session.
func TestOlderLinksFileAccountEndsLinks(t *testing.T) {
	e := static(linkHost, grant.ModeLink, 0)
	e.Account = &grant.Account{Name: "svc", UID: ownerUID}
	next := e
	next.Account = &grant.Account{Name: "other", UID: otherUID}
	g, unused, cookie := restoredLinks(t, e, next)
	app := mustName(t, linkHost)
	if l, sess := g.linkLives(t, app, unused, cookie); l || sess {
		t.Errorf("after the restore: link usable %v, session live %v", l, sess)
	}
	if st := g.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Errorf("the restored cookie: %d; want 401", st)
	}
}

// Proves SPEC §6: a links file written before links recorded the entry they
// were made under gives no link and no session, even to the name and
// generation it would have matched.
func TestLinksFileWithoutEntries(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	svc := httptest.NewServer(newWSService())
	t.Cleanup(svc.Close)
	cfg := func(o *fixtureOpts) { o.config = func(c *Config) { c.UID = func() uint32 { return selfUID } } }
	f := s.start(c, cfg)
	f.sendGrant(static(linkHost, grant.ModeLink, servicePort(t, svc)))
	f.waitServing(linkHost)
	f.stop()

	// The file as the build before this one wrote it.
	token, cookie := strings.Repeat("t", link.SecretLen), strings.Repeat("c", link.SecretLen)
	hash := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	now := c.Now().Unix()
	day := int64(24 * 3600)
	old := `{"version":1,"links":[{"id":"` + strings.Repeat("1", 32) + `","hash":"` + hash(token) + `","name":"` + linkHost +
		`","payload":"","made":` + i64s(now) + `,"expires":` + i64s(now+day) + `,"uses_left":1,"session_ns":43200000000000,"idle_ns":7200000000000}],` +
		`"sessions":[{"id":"` + strings.Repeat("2", 32) + `","link":"` + strings.Repeat("3", 32) + `","hash":"` + hash(cookie) + `","name":"` + linkHost +
		`","payload":"","made":` + i64s(now) + `,"expires":` + i64s(now+day) + `,"last":` + i64s(now) + `,"idle_ns":7200000000000}]}`
	if err := s.dir.Write(linksFile, []byte(old)); err != nil {
		t.Fatal(err)
	}
	g := s.start(c, cfg)
	g.serial = f.serial
	testutil.Eventually(t, within, "the stored grant served again", func() bool { return g.servingIs(linkHost) })
	if l, sess := g.linkLives(t, mustName(t, linkHost), token, cookie); l || sess {
		t.Errorf("from the old file: link usable %v, session live %v", l, sess)
	}
	if st := g.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Errorf("the old file's cookie: %d; want 401", st)
	}
}

func i64s(n int64) string { return strconv.FormatInt(n, 10) }

// Proves SPEC §6: a link or session made under another entry than the one
// in force gives nothing even before a sweep has ended it: it cannot be
// opened, confirmed or used.
func TestOtherEntryRefusedBeforeSweep(t *testing.T) {
	w := startLinks(t, nil)
	app := mustName(t, linkHost)
	p := w.blue.impl
	now := p.timeNow()
	o := link.DefaultOptions()
	o.Uses = 2
	p.lmu.Lock()
	// The name's entry in force is generation 1 with svc:1001; these are
	// generation 2's, as from a links file newer than the grant.
	tok, _, err := p.links.NewLink(app, link.Entry{Generation: 2, Account: "svc", UID: ownerUID}, o, now, crand.Reader)
	var cookie string
	if err == nil {
		_, cookie, _, err = p.links.Confirm(app, tok, now, crand.Reader)
	}
	p.lmu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if l, sess := w.linkLives(t, app, tok.Reveal(), cookie); l || sess {
		t.Fatalf("link usable %v, session live %v", l, sess)
	}
	if st := w.statusWith(t, linkHost, link.Path+"?t="+tok.Reveal()); st != http.StatusForbidden {
		t.Fatalf("opening the link: %d; want 403", st)
	}
	rc := w.rawTo(t, linkHost)
	rc.write(request("POST", linkHost, link.Path, "t="+tok.Reveal()))
	if resp, _ := rc.response("POST"); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("confirming the link: %d; want 403", resp.StatusCode)
	}
	if st := w.statusWith(t, linkHost, "/", cookie); st != http.StatusUnauthorized {
		t.Fatalf("the session: %d; want 401", st)
	}
	if !logged(w.log, "request answered by blue", "reason=other-entry") {
		t.Fatal("the reason is not logged")
	}
}
