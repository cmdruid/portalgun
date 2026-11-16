package blue

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/sockpath"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The accounts of the unlisted-portal tests: wildAcct (W) is the wildcard's
// account, doorAcct (X) another account that owns an unlisted portal under
// the wildcard. passwdSample gives both their numbers.
var (
	wildAcct = grant.Account{Name: "svc", UID: ownerUID}
	doorAcct = grant.Account{Name: "other", UID: otherUID}
)

// missingDoor is a name of an unlisted portal's shape that no grant holds.
const missingDoor = "zyxwvutsrqponmlkjihgfedcba." + hiveBase

// doorEntry is an unlisted portal at doorFixed of mode (link, key or both)
// to port, owned by account, or by the wildcard's account if account is nil.
func doorEntry(mode grant.Mode, port int, account *grant.Account) grant.Entry {
	e := grant.Entry{Kind: grant.KindFixed, Name: doorFixed, Door: true, Mode: mode, Port: port, Account: account}
	if mode.HasLink() {
		e.Generation = 1
	}
	if mode.HasKey() {
		e.KeyGeneration = 1
		e.Route = &grant.Route{Path: portRoute, Methods: []string{"GET", "POST"}, MaxBody: routeMaxBody}
	}
	return e
}

// doorGrant is a grant whose wildcard hive has the account wild (none if
// nil) and holds e; format 2, or 1 if e has no account of its own.
func doorGrant(wild *grant.Account, es ...grant.Entry) *grant.Grant {
	g := &grant.Grant{Format: 1, Wildcard: "hive", WildcardAccount: wild, Expires: time.Now().Unix() + 3600, Entries: es}
	g.Format = g.LowestFormat()
	return g
}

// asFormat is the edit for grantFor that writes the grant in the lowest
// format that can carry it, with the wildcard's account wild (none if nil),
// and, with no wildcard account, the issuer the wildcard then needs.
func asFormat(wild *grant.Account) func(*grant.Grant) {
	return func(g *grant.Grant) {
		g.WildcardAccount = wild
		if wild == nil {
			g.WildcardIssuer = secondAddr
		}
		g.Format = g.LowestFormat()
	}
}

// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal with an account
// of its own (X) under a wildcard whose account is another (W) is managed
// by X, root and blue's own account; W is refused its keys and links with
// the very verdict a name that is not there gets; an unlisted portal with no
// account of its own (format 1) is still the wildcard's account's.
func TestUnlistedOwnerManages(t *testing.T) {
	const self = 900
	passwd := func() []byte { return []byte(passwdSample) }
	own := doorGrant(&wildAcct, doorEntry(grant.ModeLinkKey, 8080, &doorAcct))
	old := doorGrant(&wildAcct, doorEntry(grant.ModeLinkKey, 8080, nil))
	if own.Format != 2 || old.Format != 1 {
		t.Fatalf("formats %d and %d; want 2 and 1", own.Format, old.Format)
	}
	for _, way := range []struct {
		what string
		has  func(grant.Mode) bool
	}{{"links", grant.Mode.HasLink}, {"keys", grant.Mode.HasKey}} {
		for _, c := range []struct {
			what   string
			g      *grant.Grant
			name   string
			caller uint32
			want   linkVerdict
		}{
			// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal's own account manages it.
			{"its own account", own, doorFixed, doorAcct.UID, linkAllowed},
			// Proves SPEC §6 ("Proposed for phase M"): the wildcard's account is refused another account's unlisted portal.
			{"the wildcard's account", own, doorFixed, wildAcct.UID, linkNotAllowed},
			// Proves SPEC §6 ("Proposed for phase M"): the wildcard's account gets the same verdict for a portal that is not there.
			{"the wildcard's account, no such portal", own, missingDoor, wildAcct.UID, linkNotAllowed},
			// Proves SPEC §6 ("Proposed for phase M"): root manages an unlisted portal of any account.
			{"root", own, doorFixed, 0, linkAllowed},
			// Proves SPEC §6 ("Proposed for phase M"): blue's own account manages an unlisted portal of any account.
			{"blue's own account", own, doorFixed, self, linkAllowed},
			// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal with no account of its own is the wildcard's account's.
			{"format 1, the wildcard's account", old, doorFixed, wildAcct.UID, linkAllowed},
			// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal with no account of its own is no other account's.
			{"format 1, another account", old, doorFixed, doorAcct.UID, linkNotAllowed},
		} {
			v, _ := mayManageWay(c.g, time.Now().Unix(), mustName(t, c.name), c.caller, self, passwd, true, way.has)
			if v != c.want {
				t.Errorf("%s, %s: %v; want %v", way.what, c.what, v, c.want)
			}
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): through blue itself, the
// wildcard's account asking about another account's unlisted portal gets,
// for every key, link and mapping request, the very error it gets for a
// portal that is not there; the portal's own account and root are answered;
// the overview names the portal's own account as its owner.
func TestUnlistedRefusalsAlike(t *testing.T) {
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		c.UID = func() uint32 { return selfUID }
		c.AccountFile = func() ([]byte, error) { return []byte(passwdSample), nil }
	}})
	f.sendAccepted(t, []grant.Entry{doorEntry(grant.ModeLinkKey, 8080, &doorAcct)}, asFormat(&wildAcct))
	door, missing := mustName(t, doorFixed), mustName(t, missingDoor)
	asks := []struct {
		what string
		do   func(caller uint32, n names.Name) error
	}{
		{"new key", func(c uint32, n names.Name) error { _, err := f.blue.NewKey(c, n, 0, ""); return err }},
		{"keys", func(c uint32, n names.Name) error { _, err := f.blue.Keys(c, n); return err }},
		{"revoke key", func(c uint32, n names.Name) error {
			_, err := f.blue.RevokeKey(c, n, strings.Repeat("a", 32))
			return err
		}},
		{"revoke keys", func(c uint32, n names.Name) error { _, err := f.blue.RevokeKeys(c, n); return err }},
		{"new link", func(c uint32, n names.Name) error { _, err := f.blue.NewLink(c, n, link.DefaultOptions()); return err }},
		{"links", func(c uint32, n names.Name) error { _, err := f.blue.Links(c, n); return err }},
		{"revoke link", func(c uint32, n names.Name) error {
			_, err := f.blue.RevokeLink(c, n, link.ID(strings.Repeat("a", 32)))
			return err
		}},
		{"revoke links", func(c uint32, n names.Name) error { _, err := f.blue.RevokeLinks(c, n); return err }},
		{"map", func(c uint32, n names.Name) error { return f.blue.Map(c, n, 20000) }},
		{"unmap", func(c uint32, n names.Name) error { return f.blue.Unmap(c, n) }},
	}
	for _, a := range asks {
		hidden, absent := a.do(wildAcct.UID, door), a.do(wildAcct.UID, missing)
		if hidden == nil || absent == nil || hidden != absent || hidden.Error() != absent.Error() {
			t.Errorf("%s: the wildcard's account was told %v about the hidden portal and %v about none", a.what, hidden, absent)
		}
	}
	for _, caller := range []uint32{doorAcct.UID, 0, selfUID} {
		if _, err := f.blue.Keys(caller, door); err != nil {
			t.Errorf("keys as %d: %v", caller, err)
		}
		if _, err := f.blue.Links(caller, door); err != nil {
			t.Errorf("links as %d: %v", caller, err)
		}
	}
	o := f.blue.Overview()
	i := slices.IndexFunc(o.Names, func(s NameState) bool { return s.Name == doorFixed })
	if i < 0 || !o.Names[i].Door || !o.Names[i].HasOwner || o.Names[i].OwnerUID != doorAcct.UID {
		t.Fatalf("the overview's unlisted portal: %+v", o.Names)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the owner a connection to an
// unlisted portal is judged by (view.lookup) and the owner the report shows
// are the portal's own account when it has one, the wildcard's otherwise;
// the stray-socket check counts the portal's own account as its socket's
// owner, so the wildcard's account's file there is misplaced.
func TestUnlistedOwnerJudged(t *testing.T) {
	n := mustName(t, doorFixed)
	for _, c := range []struct {
		what string
		g    *grant.Grant
		want uint32
	}{
		{"its own account", doorGrant(&wildAcct, doorEntry(grant.ModeLink, 8080, &doorAcct)), doorAcct.UID},
		{"no wildcard account", doorGrant(nil, doorEntry(grant.ModeLink, 8080, &doorAcct)), doorAcct.UID},
		{"format 1", doorGrant(&wildAcct, doorEntry(grant.ModeLink, 8080, nil)), wildAcct.UID},
	} {
		d, ok := view{g: c.g}.lookup(n)
		if !ok || !d.owned || d.owner != c.want {
			t.Errorf("%s: lookup gives owner %d (owned %v, served %v); want %d", c.what, d.owner, d.owned, ok, c.want)
		}
		if o := ownerOf(d); o == nil || *o != c.want {
			t.Errorf("%s: the report's owner is not %d", c.what, c.want)
		}
	}

	e := doorEntry(grant.ModeLink, 0, &doorAcct)
	e.Socket = "other"
	owners := sockOwners(doorGrant(&wildAcct, e))["other"]
	if !slices.Equal(owners, []uint32{doorAcct.UID}) {
		t.Fatalf("owners of the unlisted portal's socket: %v; want [%d]", owners, doorAcct.UID)
	}
	const gid = 4000
	sock := func(uid uint32) sockpath.Facts {
		return sockpath.Facts{Type: sockpath.Socket, UID: uid, GID: gid, Perm: 0o660}
	}
	if got := sockClassOf(sock(doorAcct.UID), owners, gid); got != sockExpected {
		t.Errorf("the portal's own account's file: %d; want expected", got)
	}
	if got := sockClassOf(sock(wildAcct.UID), owners, gid); got != sockMisplaced {
		t.Errorf("the wildcard's account's file: %d; want misplaced", got)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a grant whose wildcard has no
// account (format 2, an issuer of its own) gives nobody random names to map,
// lets nobody ask for a chosen name under the wildcard, keeps no mapping,
// and still serves its unlisted portal as its own account's; blue accepts
// it and answers without failing.
func TestNilWildcardAccount(t *testing.T) {
	g := doorGrant(nil, doorEntry(grant.ModeLink, 8080, &doorAcct))
	tunnel := mustName(t, testTunnel)
	pw := []byte(passwdSample)
	for _, caller := range []uint32{wildAcct.UID, doorAcct.UID, 1100} {
		if v := mayMap(g, caller, selfUID, pw); v != mapNotAllowed {
			t.Errorf("map by %d: %v; want not allowed", caller, v)
		}
		if v := mayUnmap(g, caller, selfUID, pw); v != mapNotAllowed {
			t.Errorf("unmap by %d: %v; want not allowed", caller, v)
		}
	}
	if v := mayUnmap(g, 0, selfUID, pw); v != mapAllowed {
		t.Errorf("unmap by root: %v; want allowed", v)
	}
	if mappingKept(g, mapping{name: mustName(t, randA), port: 20000, owner: grant.Account{Name: "hive", UID: 1100}}) {
		t.Error("a mapping kept under a wildcard with no account")
	}
	for _, a := range []grant.Account{wildAcct, doorAcct, {Name: "hive", UID: 1100}} {
		if requestable(mustName(t, "chosen."+hiveBase), tunnel, g, a) {
			t.Errorf("%s may ask for a chosen name under a wildcard with no account", a.Name)
		}
	}
	if !requestable(mustName(t, "app.example.test"), tunnel, g, doorAcct) {
		t.Error("a name under the zone is no longer requestable")
	}

	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		c.UID = func() uint32 { return selfUID }
		c.AccountFile = func() ([]byte, error) { return []byte(passwdSample), nil }
	}})
	f.sendAccepted(t, []grant.Entry{doorEntry(grant.ModeLink, 8080, &doorAcct)}, asFormat(nil))
	if in := f.blue.impl.inForce(); in == nil || in.Format != 2 || in.WildcardAccount != nil {
		t.Fatalf("the grant in force: %+v", in)
	}
	o := f.blue.Overview()
	if i := slices.IndexFunc(o.Names, func(s NameState) bool { return s.Name == doorFixed }); i < 0 || o.Names[i].OwnerUID != doorAcct.UID {
		t.Fatalf("the overview: %+v", o.Names)
	}
	if err := f.blue.Map(1100, mustName(t, randA), 20000); !errors.Is(err, ErrMapNotAllowed) {
		t.Errorf("map: %v; want ErrMapNotAllowed", err)
	}
	if _, err := f.blue.Register(wildAcct.UID, mustName(t, "chosen."+hiveBase), 8080, grant.ModeOpen); !errors.Is(err, ErrRequestName) {
		t.Errorf("a request for a chosen name: %v; want ErrRequestName", err)
	}
	if _, err := f.blue.Links(doorAcct.UID, mustName(t, doorFixed)); err != nil {
		t.Errorf("the unlisted portal's own account: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): blue accepts a format-2 grant,
// stores it, and puts it in force again from its state at start.
func TestFormat2GrantStored(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	f := s.start(c, nil)
	f.sendAccepted(t, []grant.Entry{doorEntry(grant.ModeLink, 8080, &doorAcct)}, asFormat(&wildAcct))
	serial := f.serial
	f.stop()
	g := s.start(c, nil)
	testutil.Eventually(t, within, "the stored grant in force", func() bool {
		in := g.blue.impl.inForce()
		return in != nil && in.Serial == serial
	})
	in := g.blue.impl.inForce()
	if in.Format != 2 {
		t.Fatalf("the stored grant's format %d; want 2", in.Format)
	}
	if e, ok := in.Lookup(mustName(t, doorFixed)); !ok || in.Owner(e) == nil || *in.Owner(e) != doorAcct {
		t.Fatal("the stored grant lost the unlisted portal's own account")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal's keys and
// links live on when its grant moves from format 1 (the wildcard's account
// A owns it) to format 2 with A as the portal's own account, and when the
// wildcard's account then changes; they end, at once and at the edge, when
// the portal's own account becomes another.
func TestUnlistedKeepsKeysAndLinks(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	w.startOn(s, c, nil)
	a := wildAcct // the port's service is a's (keyWorld.config)
	send := func(wild, own *grant.Account) {
		t.Helper()
		w.sendAccepted(t, []grant.Entry{doorEntry(grant.ModeLinkKey, w.port, own)}, asFormat(wild))
	}
	send(&a, nil)
	if w.blue.impl.inForce().Format != 1 {
		t.Fatal("the first grant is not format 1")
	}
	k := w.newKey(t, doorFixed, 0, "")
	m, err := w.blue.NewLink(w.socks.me, mustName(t, doorFixed), link.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	_, tok, _ := strings.Cut(m.URL, "t=")
	door := mustName(t, doorFixed)
	lives := func(when string, want bool) {
		t.Helper()
		resp, body := w.keyStatus(t, doorFixed, k.Key, portRoute)
		if ok := resp.StatusCode == http.StatusOK && body == "from the service"; ok != want {
			t.Fatalf("%s: the key gets %d %q; want it to work: %v", when, resp.StatusCode, body, want)
		}
		if !want && (resp.StatusCode != http.StatusUnauthorized || body != wantNoSession) {
			t.Fatalf("%s: %d %q; want the link name's 401", when, resp.StatusCode, body)
		}
		if l, _ := w.linkLives(t, door, tok, ""); l != want {
			t.Fatalf("%s: the link lives: %v; want %v", when, l, want)
		}
	}
	lives("format 1", true)
	send(&a, &a)
	if w.blue.impl.inForce().Format != 2 {
		t.Fatal("the second grant is not format 2")
	}
	lives("format 2, the same account its own", true)
	send(&grant.Account{Name: "hive", UID: 1100}, &a)
	lives("format 2, another wildcard account", true)
	if logged(w.log, "keys ended: their name's entry changed") || slices.ContainsFunc(w.log.all(), func(l string) bool { return strings.Contains(l, "links ended") }) {
		t.Fatalf("something ended: %q", w.log.all())
	}
	send(&a, &doorAcct)
	lives("another account its own", false)
	if !logged(w.log, "keys ended: their name's entry changed", "keys=1") {
		t.Fatalf("the keys' ending is not logged: %q", w.log.all())
	}
}

// Proves SPEC §6 ("Proposed for phase M"): each connection to an unlisted
// portal is judged by the portal's own account: one whose port the
// wildcard's account's service holds is refused with blue's fixed 502 when
// the portal is another account's, and served when it is the wildcard's
// account's own.
func TestUnlistedOwnerAtTheEdge(t *testing.T) {
	s := newSameRed(t)
	c := testutil.NewClock(time.Now())
	w := newKeyWorld(t)
	w.startOn(s, c, nil)
	a := wildAcct // the port's service is a's (keyWorld.config)
	w.sendAccepted(t, []grant.Entry{doorEntry(grant.ModeKey, w.port, &a)}, asFormat(&a))
	k := w.newKey(t, doorFixed, 0, "")
	if resp, body := w.keyStatus(t, doorFixed, k.Key, portRoute); resp.StatusCode != http.StatusOK || body != "from the service" {
		t.Fatalf("its own account's portal: %d %q", resp.StatusCode, body)
	}
	w.sendAccepted(t, []grant.Entry{doorEntry(grant.ModeKey, w.port, &doorAcct)}, asFormat(&a))
	k = w.newKey(t, doorFixed, 0, "")
	before := w.portSvc.count()
	if resp, body := w.keyStatus(t, doorFixed, k.Key, portRoute); resp.StatusCode != http.StatusBadGateway || body != bodyBadGateway {
		t.Fatalf("another account's portal on the wildcard account's port: %d %q; want blue's 502", resp.StatusCode, body)
	}
	if w.portSvc.count() != before {
		t.Fatal("the wildcard account's service was sent the request")
	}
	if !slices.ContainsFunc(w.log.all(), func(l string) bool {
		return strings.Contains(l, "its connection was not accepted by the name's account") && strings.Contains(l, doorFixed)
	}) {
		t.Fatalf("the refusal is not logged: %q", w.log.all())
	}
}
