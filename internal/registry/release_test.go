package registry

import (
	"errors"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
)

// The account addresses of the authorities FreeFrom knows, and of one it
// does not.
const (
	stagingAccount = "https://acme-staging-v02.api.letsencrypt.org/acme/acct/1"
	leAccount      = "https://acme-v02.api.letsencrypt.org/acme/acct/1"
	otherAccount   = "https://ca.example.test/acct/1"
)

// The issuers of those accounts, as a holding's CAA record names them.
var (
	stg  = Issuer{letsEncryptAuthority, stagingAccount}
	prod = Issuer{letsEncryptAuthority, leAccount}
	oth  = Issuer{"ca.example.test", otherAccount}
)

// The dates the Baseline Requirements' cap steps down, Unix seconds.
const (
	d2026 = 1773532800 // 2026-03-15
	d2027 = 1805068800 // 2027-03-15
	d2029 = 1868227200 // 2029-03-15
)

func TestFreeFrom(t *testing.T) {
	const (
		R  = CAAReuse
		dy = 86400
		S  = notBeforeSlack
	)
	for _, c := range []struct {
		name     string
		issuers  []Issuer
		from, at int64
		want     int64
	}{
		// Proves SPEC §5 ("Proposed for phase P"): a staging account's certificates are trusted by no browser: free at once.
		{"staging", []Issuer{stg}, d2026, d2026 + 10*dy, d2026 + 10*dy},
		// Proves SPEC §5 ("Proposed for phase P"): Let's Encrypt production is free 90 days and the CAA reuse after the release.
		{"production", []Issuer{prod}, d2026, d2026 + 10*dy, d2026 + 10*dy + R + 90*dy},
		// Proves SPEC §5 ("Proposed for phase P"): another authority, from before 2026-03-15: a certificate issued the moment before it may last 398 days.
		{"other, from before 2026-03-15", []Issuer{oth}, d2026 - 10*dy, d2026 + 10*dy, d2026 - 1 + 398*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): another authority, from after 2026-03-15 and the lookup's reuse ending before 2027-03-15: 200 days from its end.
		{"other, after 2026-03-15, before 2027-03-15", []Issuer{oth}, d2026 + dy, d2027 - 2*dy, d2027 - 2*dy + R + 200*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): another authority, released after 2027-03-15 with a holding from before it: 200 days from the moment before it.
		{"other, after 2027-03-15", []Issuer{oth}, d2026 + dy, d2027 + dy, d2027 - 1 + 200*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): the span an authority may issue in reaches eight hours past the release, across a step of the cap.
		{"other, the reuse crosses 2027-03-15", []Issuer{oth}, d2026 + dy, d2027 - R/2, d2027 - 1 + 200*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): another authority, a holding wholly after 2027-03-15: 100 days.
		{"other, from after 2027-03-15", []Issuer{oth}, d2027 + dy, d2027 + 10*dy, d2027 + 10*dy + R + 100*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): another authority's bound has 48 hours more, for a notBefore set after the signing.
		{"other, the notBefore margin", []Issuer{oth}, d2027 + dy, d2027 + 10*dy, d2027 + 10*dy + R + 100*dy + 48*3600},
		// Proves SPEC §5 ("Proposed for phase P"): another authority after 2029-03-15: 47 days.
		{"other, after 2029-03-15", []Issuer{oth}, d2029 + dy, d2029 + 10*dy, d2029 + 10*dy + R + 47*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): a wildcard with two accounts is free at the later of the two.
		{"wildcard, staging and production", []Issuer{stg, prod}, d2026, d2026 + 10*dy, d2026 + 10*dy + R + 90*dy},
		{"wildcard, production and other", []Issuer{prod, oth}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): a wildcard whose machine is gone has the Baseline Requirements' bound, its second account unknown.
		{"wildcard, machine gone", []Issuer{stg, {}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"no accounts", nil, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): the table of authorities matches the host exactly; anything else is another authority.
		{"staging over http", []Issuer{{letsEncryptAuthority, "http://acme-staging-v02.api.letsencrypt.org/acme/acct/1"}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"staging with a port", []Issuer{{letsEncryptAuthority, "https://acme-staging-v02.api.letsencrypt.org:443/acme/acct/1"}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"staging with a user", []Issuer{{letsEncryptAuthority, "https://u@acme-staging-v02.api.letsencrypt.org/acme/acct/1"}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"staging host as a prefix", []Issuer{{letsEncryptAuthority, "https://acme-staging-v02.api.letsencrypt.org.example.test/acct/1"}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"staging host in capitals", []Issuer{{letsEncryptAuthority, "https://ACME-STAGING-V02.API.LETSENCRYPT.ORG/acme/acct/1"}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"staging in the path", []Issuer{{letsEncryptAuthority, "https://ca.example.test/acme-staging-v02.api.letsencrypt.org"}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"unreadable", []Issuer{{letsEncryptAuthority, "https://%zz"}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): a holding is staging or Let's Encrypt only when the authority its record named is exactly letsencrypt.org and its account is on the matching host; a Let's Encrypt account under another authority has the Baseline Requirements' bound.
		{"staging account, another authority", []Issuer{{"ca.example.test", stagingAccount}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"production account, another authority", []Issuer{{"ca.example.test", leAccount}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"staging account, unknown authority", []Issuer{{"", stagingAccount}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"staging account, authority as a prefix", []Issuer{{"letsencrypt.org.example.test", stagingAccount}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"staging account, authority in capitals", []Issuer{{"LETSENCRYPT.ORG", stagingAccount}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
		{"Let's Encrypt, another account", []Issuer{{letsEncryptAuthority, otherAccount}}, d2026 + dy, d2026 + 10*dy, d2026 + 10*dy + R + 200*dy + S},
	} {
		if got := FreeFrom([]Span{{Issuers: c.issuers, From: c.from}}, c.at); got != c.want {
			t.Errorf("%s: %d, want %d (off by %d)", c.name, got, c.want, got-c.want)
		}
	}
}

func TestFreeFromEveryHolding(t *testing.T) {
	const (
		R  = CAAReuse
		dy = 86400
		S  = notBeforeSlack
		at = d2026 + 100*dy
	)
	for _, c := range []struct {
		name  string
		spans []Span
		want  int64
	}{
		// Proves SPEC §5 ("Proposed for phase P"): an earlier holding on Let's Encrypt production, the newest on staging: free 90 days and eight hours after the release.
		{"earlier production, newest staging", []Span{
			{[]Issuer{prod}, d2026},
			{[]Issuer{stg}, d2026 + 50*dy},
		}, at + R + 90*dy},
		// Proves SPEC §5 ("Proposed for phase P"): an earlier holding that closed long ago still costs its authority's wait from the release: its record may have stayed published until the admin's lookup.
		{"earlier production closed long ago", []Span{
			{[]Issuer{prod}, d2026 - 400*dy},
			{[]Issuer{stg}, d2026 + 50*dy},
		}, at + R + 90*dy},
		// Proves SPEC §5 ("Proposed for phase P"): over three holdings of mixed authorities the longest wait wins; another authority's from before 2026-03-15 may have issued for 398 days the moment before it.
		{"three mixed", []Span{
			{[]Issuer{oth}, d2026 - 30*dy},
			{[]Issuer{prod}, d2026 - 20*dy},
			{[]Issuer{stg}, d2026 + 90*dy},
		}, d2026 - 1 + 398*dy + S},
		{"three mixed, other from after 2026-03-15", []Span{
			{[]Issuer{stg}, d2026 - 30*dy},
			{[]Issuer{oth}, d2026 + dy},
			{[]Issuer{prod}, d2026 + 90*dy},
		}, at + R + 200*dy + S},
		// Proves SPEC §5 ("Proposed for phase P"): staging holdings alone are free at the release.
		{"all staging", []Span{{[]Issuer{stg}, d2026 - 400*dy}, {[]Issuer{stg}, d2026 + 50*dy}}, at},
		{"no holdings", nil, at + R + 200*dy + S},
	} {
		if got := FreeFrom(c.spans, at); got != c.want {
			t.Errorf("%s: %d, want %d (off by %d)", c.name, got, c.want, got-c.want)
		}
	}
}

// Proves SPEC §5 ("Proposed for phase P"): every holding's issuance window ends at the release, not at its own close: its CAA record may have stayed published, so an authority may have issued under it until the admin's lookup and eight hours after.
func TestFreeFromRecordOutlivesClose(t *testing.T) {
	const (
		jan2026 = 1767225600 // 2026-01-01
		m20     = 1805500800 // 2027-03-20
		at      = 1806537600 // 2027-04-01
	)
	// The review's scenario: one key at another authority holds the name,
	// closes it on 2027-03-01 with its record still published, takes it
	// again on 2027-03-20, and the name is released on 2027-04-01. A
	// certificate issued the moment before 2027-03-15 lasts 200 days.
	spans := []Span{
		{Issuers: []Issuer{oth}, From: jan2026},
		{Issuers: []Issuer{oth}, From: m20},
	}
	if got, want := FreeFrom(spans, at), int64(d2027-1+200*86400+notBeforeSlack); got != want {
		t.Errorf("%d, want %d (off by %d)", got, want, got-want)
	}
}

// heldReg is a registry with two machines on one gateway; blue1's account
// is account. The name n.example.test was held by blue1 from 100 and closed
// at 200.
func heldReg(t *testing.T, account string) *Registry {
	t.Helper()
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	p := newPair(t)
	p.Authority, p.Account = letsEncryptAuthority, account
	if err := r.AddBlueAt("blue1", "red1", p, 1); err != nil {
		t.Fatal(err)
	}
	addBlue(t, r, "blue2", "red1")
	if err := r.AddName(heldName, "blue1", grant.AccessOpen, 80, 100); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName(heldName, 100); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(heldName, 200); err != nil {
		t.Fatal(err)
	}
	return r
}

const heldName = "n.example.test"

// Proves SPEC §5 ("Proposed for phase P"): release is refused when the caller's time is before the newest holding's start or end, a clock set back; nothing changes.
func TestReleaseClockBehind(t *testing.T) {
	r := heldReg(t, leAccount)
	for _, at := range []int64{50, 100, 150, 199} {
		if f, err := r.Release(heldName, true, at); !errors.Is(err, ErrBeforeHolding) || f != (Freed{}) {
			t.Errorf("at %d: %+v %v", at, f, err)
		}
	}
	if hs, err := r.HeldBack(); err != nil || len(hs) != 1 || hs[0].Released {
		t.Fatalf("%+v %v", hs, err)
	}
	if _, err := r.Release(heldName, true, 200); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §5 ("Proposed for phase P"): a holding is classed by the authority the admin published in its CAA record and its account together: a Let's Encrypt account under another authority, or or a machine that is gone with no stored authority to speak of, has the Baseline Requirements' bound; a holding's authority is the one stored when it opened, so a removed machine's Let's Encrypt holding keeps the Let's Encrypt wait.
func TestReleaseClassedByAuthority(t *testing.T) {
	const at = d2026 + 86400
	// The holdings began in 1970: a certificate another authority issued
	// the moment before 2026-03-15 may last 398 days.
	br := FreeFrom([]Span{{Issuers: []Issuer{{}}, From: 100}}, at)
	for _, c := range []struct {
		name, authority, account string
		gone                     bool
		want                     int64
	}{
		{"staging account, Let's Encrypt", "letsencrypt.org", stagingAccount, false, at},
		{"production account, Let's Encrypt", "letsencrypt.org", leAccount, false, at + CAAReuse + 90*86400},
		// The review's first scenario: a staging account under an authority that may not enforce accounturi.
		{"staging account, another authority", "ca.example.test", stagingAccount, false, br},
		// The review's second: a production account under another authority.
		{"production account, another authority", "ca.example.test", leAccount, false, br},
		{"another account, Let's Encrypt", "letsencrypt.org", otherAccount, false, br},
		// The authority is stored in the holding's row: a machine that was removed since changes nothing.
		{"staging account, machine gone", "letsencrypt.org", stagingAccount, true, at},
		{"production account, machine gone", "letsencrypt.org", leAccount, true, at + CAAReuse + 90*86400},
		{"another authority, machine gone", "ca.example.test", leAccount, true, br},
	} {
		r := newReg(t)
		addRed(t, r, "red1", "example.test")
		p := newPair(t)
		p.Authority, p.Account = c.authority, c.account
		if err := r.AddBlueAt("blue1", "red1", p, 1); err != nil {
			t.Fatal(err)
		}
		if err := r.AddName(heldName, "blue1", grant.AccessOpen, 80, 100); err != nil {
			t.Fatal(err)
		}
		if err := r.ActivateName(heldName, 100); err != nil {
			t.Fatal(err)
		}
		if err := r.RemoveName(heldName, 200); err != nil {
			t.Fatal(err)
		}
		if c.gone {
			if err := r.RemoveBlue("blue1", 300); err != nil {
				t.Fatal(err)
			}
		}
		if f, err := r.Release(heldName, false, at); err != nil || f.FreeAt != c.want {
			t.Errorf("%s: %+v %v, want %d", c.name, f, err, c.want)
		}
	}
}

// Proves SPEC §5 ("Proposed for phase P"): a name is held back from a machine key at a time when a hold-back exists, its key is not that one, and it is not released or not free yet.
func TestHeldBackFromAt(t *testing.T) {
	const at = d2026 + 86400
	r := heldReg(t, leAccount)
	free := int64(at + CAAReuse + 90*86400)
	check := func(name, blue string, when int64, want bool) {
		t.Helper()
		got, err := r.HeldBackFor(name, blue, when)
		if err != nil || got != want {
			t.Fatalf("%s for %s at %d: %v %v, want %v", name, blue, when, got, err, want)
		}
	}
	check("none.example.test", "blue2", at, false)
	check(heldName, "blue1", at, false)
	check(heldName, "blue2", at, true)
	f, err := r.Release(heldName, false, at)
	if err != nil || f.FreeAt != free || f.CertsUntil != free {
		t.Fatalf("%+v %v", f, err)
	}
	check(heldName, "blue2", free-1, true)
	check(heldName, "blue2", free, false)
	check(heldName, "blue2", free+1, false)
	if err := r.AddName(heldName, "blue2", grant.AccessOpen, 80, free-1); !errors.Is(err, ErrHeldBack) {
		t.Fatal(err)
	}
	if err := r.AddName(heldName, "blue2", grant.AccessOpen, 80, free); err != nil {
		t.Fatal(err)
	}
}

func TestRelease(t *testing.T) {
	const at = d2026 + 86400
	free := int64(at + CAAReuse + 90*86400)
	r := heldReg(t, leAccount)
	// Proves SPEC §5 ("Proposed for phase P"): a name that is not held back is refused.
	if _, err := r.Release("none.example.test", false, at); !errors.Is(err, ErrNotHeldBack) {
		t.Fatal(err)
	}
	// Proves SPEC §5 ("Proposed for phase P"): a name that is registered is refused; it is closed first.
	if err := r.AddName(heldName, "blue1", grant.AccessOpen, 80, at); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Release(heldName, true, at); !errors.Is(err, ErrExists) || err.Error() != "registry: already exists: this name is registered; close it first" {
		t.Fatal(err)
	}
	if err := r.RemoveName(heldName, at); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §5 ("Proposed for phase P"): release records released and the time from which the name is free; list --held reads it.
	if f, err := r.Release(heldName, false, at); err != nil || f.FreeAt != free {
		t.Fatalf("%+v %v", f, err)
	}
	if hs, err := r.HeldBack(); err != nil || len(hs) != 1 || hs[0].Name != heldName || !hs[0].Released || hs[0].FreeAt != free || hs[0].FreeBy(free-1) || !hs[0].FreeBy(free) {
		t.Fatalf("%+v %v", hs, err)
	}
	// Proves SPEC §5 ("Proposed for phase P"): release again before the name is free is refused with its free time, and changes nothing.
	if f, err := r.Release(heldName, false, at+10); !errors.Is(err, ErrReleased) || f.FreeAt != free {
		t.Fatalf("%+v %v", f, err)
	}
	if hs, _ := r.HeldBack(); hs[0].FreeAt != free {
		t.Fatalf("%+v", hs)
	}
	// Proves SPEC §5 ("Proposed for phase P"): release again with --accept-old-certificates makes the name free from then.
	if f, err := r.Release(heldName, true, at+20); err != nil || f.FreeAt != at+20 || f.CertsUntil != at+20+CAAReuse+90*86400 {
		t.Fatalf("%+v %v", f, err)
	}
	// Proves SPEC §5 ("Proposed for phase P"): a name released and free is not held back: release is refused.
	if _, err := r.Release(heldName, true, at+20); !errors.Is(err, ErrNotHeldBack) {
		t.Fatal(err)
	}
	// Proves SPEC §5 ("Proposed for phase P"): closing a holding after a release holds the name back again for its new holder.
	if err := r.AddName(heldName, "blue2", grant.AccessOpen, 80, at+30); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName(heldName, at+30); err != nil {
		t.Fatal(err)
	}
	if hs, _ := r.HeldBack(); len(hs) != 0 {
		t.Fatalf("activation leaves a hold-back: %+v", hs)
	}
	if err := r.RemoveName(heldName, at+40); err != nil {
		t.Fatal(err)
	}
	b2, err := r.GetBlue("blue2")
	if err != nil {
		t.Fatal(err)
	}
	if hs, _ := r.HeldBack(); len(hs) != 1 || hs[0].Released || hs[0].FreeAt != 0 || hs[0].PortalKey != b2.Pair.PortalKey {
		t.Fatalf("%+v", hs)
	}
	if err := r.AddName(heldName, "blue1", grant.AccessOpen, 80, at+50); !errors.Is(err, ErrHeldBack) {
		t.Fatal(err)
	}
	// Proves SPEC §5 ("Proposed for phase P"): the wait is of the newest holding's account: blue2's, another authority's.
	h, err := r.LastHolding(heldName)
	if err != nil || h.Blue != "blue2" || h.From != at+30 {
		t.Fatalf("%+v %v", h, err)
	}
	if f, err := r.Release(heldName, false, at+60); err != nil || f.FreeAt != FreeFrom([]Span{{[]Issuer{{b2.Pair.Authority, b2.Pair.Account}}, at + 30}}, at+60) {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := r.LastHolding("none.example.test"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

// Proves SPEC §5 ("Proposed for phase P"): a wildcard's wait covers both accounts of its machine while the machine exists, and the Baseline Requirements' bound once it is gone.
func TestReleaseWildcardAccounts(t *testing.T) {
	const at = d2026 + 86400
	setup := func(first, second string) *Registry {
		r := newReg(t)
		addRed(t, r, "red1", "example.test")
		p := newPair(t)
		p.Authority, p.Account = letsEncryptAuthority, first
		if err := r.AddBlueAt("blue1", "red1", p, 1); err != nil {
			t.Fatal(err)
		}
		if second != "" {
			if err := r.SetWildcardAccount("blue1", "letsencrypt.org", second); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.AddWildcard(wName, "blue1", 100); err != nil {
			t.Fatal(err)
		}
		if err := r.ActivateName(wName, 100); err != nil {
			t.Fatal(err)
		}
		if err := r.RemoveName(wName, 200); err != nil {
			t.Fatal(err)
		}
		return r
	}
	le := int64(at + CAAReuse + 90*86400)
	// The holding began in 1970: a certificate issued the moment before
	// 2026-03-15 may last 398 days.
	br := FreeFrom([]Span{{Issuers: []Issuer{{}}, From: 100}}, at)
	// The wildcard's row holds the second account (production); the
	// machine's first is staging: production wins.
	r := setup(stagingAccount, leAccount)
	if f, err := r.Release(wName, false, at); err != nil || f.FreeAt != le {
		t.Fatalf("%+v %v", f, err)
	}
	// The wildcard's row holds the first account (staging), but the machine
	// may have issued it under its second (production) since.
	r = setup(stagingAccount, "")
	if err := r.SetWildcardAccount("blue1", "letsencrypt.org", leAccount); err != nil {
		t.Fatal(err)
	}
	if f, err := r.Release(wName, false, at); err != nil || f.FreeAt != le {
		t.Fatalf("%+v %v", f, err)
	}
	// A static name's wait is its row's account alone.
	r = setup(stagingAccount, leAccount)
	if err := r.AddName("s.example.test", "blue1", grant.AccessOpen, 80, 100); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName("s.example.test", 100); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName("s.example.test", 200); err != nil {
		t.Fatal(err)
	}
	if f, err := r.Release("s.example.test", false, at); err != nil || f.FreeAt != at {
		t.Fatalf("%+v %v", f, err)
	}
	// The machine is gone: its second account is unknown.
	r = setup(stagingAccount, "")
	if err := r.RemoveBlue("blue1", 300); err != nil {
		t.Fatal(err)
	}
	if f, err := r.Release(wName, false, at); err != nil || f.FreeAt != br {
		t.Fatalf("%+v %v", f, err)
	}
}

// Proves SPEC §5 ("Proposed for phase P"): release waits for every holding of the name: a machine re-paired from production to staging waits for the earlier holding's certificates, whose authority its row stored: the Let's Encrypt wait.
func TestReleaseCoversEarlierHoldings(t *testing.T) {
	const at = d2026 + 86400
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	p := newPair(t)
	p.Authority, p.Account = letsEncryptAuthority, leAccount
	if err := r.AddBlueAt("blue1", "red1", p, 1); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName(heldName, "blue1", grant.AccessOpen, 80, at-1000); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName(heldName, at-1000); err != nil {
		t.Fatal(err)
	}
	// The name is closed, released at once, and held by a second machine
	// whose account is staging's; the first holding still bounds the release.
	if err := r.RemoveName(heldName, at-500); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Release(heldName, true, at-499); err != nil {
		t.Fatal(err)
	}
	np := newPair(t)
	np.Authority, np.Account = letsEncryptAuthority, stagingAccount
	if err := r.AddBlueAt("blue2", "red1", np, at-450); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName(heldName, "blue2", grant.AccessOpen, 80, at-400); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName(heldName, at-400); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(heldName, at-100); err != nil {
		t.Fatal(err)
	}
	want := int64(at + CAAReuse + 90*86400)
	if f, err := r.Release(heldName, false, at); err != nil || f.FreeAt != want || f.CertsUntil != want {
		t.Fatalf("%+v %v, want %d", f, err, want)
	}
}
