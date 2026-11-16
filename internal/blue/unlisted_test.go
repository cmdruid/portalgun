package blue

import (
	"slices"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The accounts of the unlisted-portal tests: wildAcct (W) is the wildcard's
// account, doorAcct (X) another account that owns an unlisted portal under
// the wildcard.
var (
	wildAcct = grant.Account{Name: "svc", UID: ownerUID}
	doorAcct = grant.Account{Name: "other", UID: otherUID}
)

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

// Proves SPEC §6 ("Proposed for phase M"): the owner a connection to an
// unlisted portal is judged by (view.lookup) and the owner the report shows
// are the portal's own account when it has one, the wildcard's otherwise.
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
}

// Proves SPEC §6 ("Proposed for phase M"): a grant whose wildcard has no
// account (format 2, an issuer of its own) still serves its unlisted portal
// as its own account's; blue accepts it and answers without failing.
func TestNilWildcardAccount(t *testing.T) {
	f := startFixture(t, fixtureOpts{config: func(c *Config) { c.OwnUID = selfUID }})
	f.sendAccepted(t, []grant.Entry{doorEntry(grant.ModeLink, 8080, &doorAcct)}, asFormat(nil))
	if in := f.blue.impl.inForce(); in == nil || in.Format != 2 || in.WildcardAccount != nil {
		t.Fatalf("the grant in force: %+v", in)
	}
	o := f.blue.Overview()
	if i := slices.IndexFunc(o.Names, func(s NameState) bool { return s.Name == doorFixed }); i < 0 || o.Names[i].OwnerUID != doorAcct.UID {
		t.Fatalf("the overview: %+v", o.Names)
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
