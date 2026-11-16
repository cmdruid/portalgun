package admin

import (
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/registry"
)

const (
	wildAuthority = "ca2.example.test"
	wildAcct1     = "https://ca2.example.test/acct/901"
	wildAcct2     = "https://ca2.example.test/acct/902"
	ownAuthRule   = "a wildcard with an authority of its own holds door names only"
)

// accountLine is the line `portal-blue wildcard-authority` prints, for blue
// machine blue (its machine key from the registry) and the account.
func (f *fixture) accountLine(blue, authority, account string) string {
	f.t.Helper()
	var key string
	f.withReg(func(r *registry.Registry) {
		b, err := r.GetBlue(blue)
		if err != nil {
			f.t.Fatal(err)
		}
		key = b.Pair.PortalKey
	})
	line, err := pairing.WildcardAccount{Format: pairing.Format, PortalKey: key, Authority: authority, Account: account}.Encode()
	if err != nil {
		f.t.Fatal(err)
	}
	return line
}

func secondCAA(account, method string) CAARecord {
	return CAARecord{Tag: "issue", Value: wildAuthority + "; accounturi=" + account + "; validationmethods=" + method}
}

// pushedGrant returns the newest pushed grant of machine blue.
func (f *fixture) pushedGrant(blue string) *grant.Grant {
	f.t.Helper()
	var g *grant.Grant
	for _, pg := range f.red.open(f.adminKey).Grants {
		if pg.Grant.Portal == blue {
			g = pg.Grant
		}
	}
	if g == nil {
		f.t.Fatal("no grant pushed")
	}
	return g
}

// Proves SPEC §6 ("The consumer's certificate"): a machine's wildcard may be issued under a second account that the admin records; the wildcard's CAA record names that authority and account with dns-01, `name verify` requires exactly it and refuses the record that names the first account, and a static name keeps the first.
func TestWildcardAccountRecordsAndVerifies(t *testing.T) {
	f := wildFixture(t)
	line := f.accountLine("b1", wildAuthority, wildAcct1)
	r := f.must(0, "blue", "wildcard-account", "b1", "--account", line)
	if !strings.Contains(r.out, wildAuthority) || !strings.Contains(r.out, wildAcct1) || !strings.Contains(r.out, "Next: add the wildcard") {
		t.Fatalf("%q", r.out)
	}
	if l := f.must(0, "blue", "list").out; !strings.Contains(l, "\twildcard "+wildAuthority+" "+wildAcct1+"\n") || strings.Contains(strings.Split(l, "\n")[1], "wildcard") {
		t.Fatalf("%q", l)
	}
	// No --random is needed: a wildcard with no random names is the default.
	r = f.must(0, "name", "add", wildName, "--blue", "b1", "--account", "svc:1001")
	want := `apps.example.test. CAA 0 issue "` + wildAuthority + "; accounturi=" + wildAcct1 + `; validationmethods=dns-01"`
	if !strings.Contains(r.out, want) || strings.Contains(r.out, f.accountOf("b1")) {
		t.Fatalf("%q", r.out)
	}
	// The zone holds the record that names the first account: refused.
	f.publishWildcard("apps", "b1")
	if r := f.run("name", "verify", wildName); r.code != 1 || !strings.Contains(r.err, msgWrongCAA) {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.res.caa["apps.example.test"] = []CAARecord{secondCAA(wildAcct1, "dns-01")}
	f.must(0, "name", "verify", wildName)

	// A static name keeps the first pair, in the record printed and in the check.
	r = f.must(0, "name", "add", "shop.example.test", "--blue", "b1", "--mode", "open", "--port", "9000")
	if !strings.Contains(r.out, `"`+testAuthority+"; accounturi="+f.accountOf("b1")+`; validationmethods=tls-alpn-01"`) {
		t.Fatalf("%q", r.out)
	}
	f.res.publish("shop.example.test")
	f.res.caa["shop.example.test"] = []CAARecord{secondCAA(wildAcct1, "tls-alpn-01")}
	if r := f.run("name", "verify", "shop.example.test"); r.code != 1 || !strings.Contains(r.err, msgWrongCAA) {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.res.caa["shop.example.test"] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + f.accountOf("b1") + "; validationmethods=tls-alpn-01"}}
	f.must(0, "name", "verify", "shop.example.test")

	// The pushed grant carries the wildcard's account, and a door under the wildcard validates in it.
	if g := f.pushedGrant("b1"); g.Wildcard != "apps" || g.WildcardIssuer != wildAcct1 {
		t.Fatalf("%+v", g)
	}
	r = f.must(0, "name", "add", "--door", "--blue", "b1", "--mode", "open", "--port", "8081")
	g := f.pushedGrant("b1")
	if g.WildcardIssuer != wildAcct1 || g.Validate() != nil || !strings.Contains(r.out, ".apps.example.test") {
		t.Fatalf("%v %+v", g.Validate(), g)
	}
	doors := 0
	for _, e := range g.Entries {
		if e.Door {
			doors++
		}
	}
	if doors != 1 {
		t.Fatalf("%+v", g.Entries)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): a machine with no wildcard account has its wildcard checked against its first account, its grant has no wildcard_issuer, and a record that names a second account is refused.
func TestWildcardWithoutAccountUsesFirstPair(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "name", "add", wildName, "--blue", "b1", "--account", "svc:1001", "--random", "1", "--ports", "5000-5009")
	f.publishWildcard("apps", "b1")
	f.res.caa["apps.example.test"] = []CAARecord{secondCAA(wildAcct1, "dns-01")}
	if r := f.run("name", "verify", wildName); r.code != 1 || !strings.Contains(r.err, msgWrongCAA) {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.res.caa["apps.example.test"] = []CAARecord{wildcardCAA(f.accountOf("b1"))}
	f.must(0, "name", "verify", wildName)
	if g := f.pushedGrant("b1"); g.Wildcard != "apps" || g.WildcardIssuer != "" {
		t.Fatalf("%+v", g)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the grant's wildcard_issuer is empty while the machine holds no wildcard, though its wildcard account is set.
func TestWildcardIssuerOnlyWithAWildcard(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "blue", "wildcard-account", "b1", "--account", f.accountLine("b1", wildAuthority, wildAcct1))
	f.activeName("shop.example.test", "b1")
	if g := f.pushedGrant("b1"); g.Wildcard != "" || g.WildcardIssuer != "" {
		t.Fatalf("%+v", g)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the wildcard account is refused for a line of another machine's key, a line that is not one, an account that is any machine's account (first or wildcard's, its own first included), and while the machine holds a wildcard; the same values again are a no-op, and different values replace when no wildcard is held.
func TestWildcardAccountRefusals(t *testing.T) {
	f := wildFixture(t)
	other := f.accountLine("b2", wildAuthority, wildAcct1)
	if r := f.run("blue", "wildcard-account", "b1", "--account", other); r.code != 1 ||
		r.err != "portalgun: refused: the account line is from another portal: its portal key is not this portal's\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if r := f.run("blue", "wildcard-account", "b1", "--account", "portalgun-account.zzz"); r.code != 1 || !strings.Contains(r.err, "refused: the account line") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if r := f.run("blue", "wildcard-account", "nope", "--account", other); r.code != 1 || !strings.Contains(r.err, "no such") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	// The machine's own first account, and another machine's first account.
	for _, acct := range []string{f.accountOf("b1"), f.accountOf("b2")} {
		if r := f.run("blue", "wildcard-account", "b1", "--account", f.accountLine("b1", testAuthority, acct)); r.code != 1 || !strings.Contains(r.err, "refused:") {
			t.Fatalf("%d %q", r.code, r.err)
		}
	}
	f.must(0, "blue", "wildcard-account", "b1", "--account", f.accountLine("b1", wildAuthority, wildAcct1))
	// Another machine's wildcard account.
	if r := f.run("blue", "wildcard-account", "b2", "--account", f.accountLine("b2", wildAuthority, wildAcct1)); r.code != 1 ||
		!strings.Contains(r.err, "another blue portal has this account") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	// And a new machine cannot be paired with an account that is a wildcard's.
	pair := pairing.Pair{Format: pairing.Format, Authority: wildAuthority, Account: wildAcct1, Formats: []int{1}}
	f.withReg(func(r *registry.Registry) {
		p, _ := f.pairString()
		np, err := pairing.ParsePair(p)
		if err != nil {
			t.Fatal(err)
		}
		pair.PortalKey, pair.CertificateKey = np.PortalKey, np.CertificateKey
		if err := r.AddBlueAt("b3", "r1", pair, 100); err == nil {
			t.Fatal("a wildcard account was taken as a first account")
		}
	})
	// The same values again: a no-op. Different values: replaced, while no wildcard is held.
	f.must(0, "blue", "wildcard-account", "b1", "--account", f.accountLine("b1", wildAuthority, wildAcct1))
	f.must(0, "blue", "wildcard-account", "b1", "--account", f.accountLine("b1", wildAuthority, wildAcct2))
	if l := f.must(0, "blue", "list").out; !strings.Contains(l, wildAcct2) || strings.Contains(l, wildAcct1) {
		t.Fatalf("%q", l)
	}
	// While a wildcard is held: the same values are still a no-op, different ones are refused.
	f.must(0, "name", "add", wildName, "--blue", "b1", "--account", "svc:1001")
	f.must(0, "blue", "wildcard-account", "b1", "--account", f.accountLine("b1", wildAuthority, wildAcct2))
	r := f.run("blue", "wildcard-account", "b1", "--account", f.accountLine("b1", wildAuthority, wildAcct1))
	if r.code != 1 || !strings.Contains(r.err, "remove the wildcard first") {
		t.Fatalf("%d %q", r.code, r.err)
	}
	// Even a pending wildcard, and after it is removed the account can be set again.
	f.must(0, "name", "rm", wildName)
	f.must(0, "blue", "wildcard-account", "b1", "--account", f.accountLine("b1", wildAuthority, wildAcct1))
}

// Proves SPEC §6 ("The consumer's certificate"): a wildcard with an authority of its own holds door names only: it takes no random names (at its creation or later), no port block, and no fixed name that is not a door, typed or approved from a request.
func TestWildcardOwnAuthorityHoldsDoorsOnly(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "blue", "wildcard-account", "b1", "--account", f.accountLine("b1", wildAuthority, wildAcct1))
	refused := "portalgun: refused: registry: invalid: " + ownAuthRule + "\n"
	if r := f.run("name", "add", wildName, "--blue", "b1", "--account", "svc:1001", "--random", "2", "--ports", "5000-5009"); r.code != 1 || r.err != refused {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if r := f.run("name", "add", wildName, "--blue", "b1", "--account", "svc:1001", "--random", "1"); r.code != 1 || r.err != refused {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if l := f.must(0, "name", "list").out; strings.Contains(l, "apps") {
		t.Fatalf("a refused wildcard is registered: %q", l)
	}
	f.must(0, "name", "add", wildName, "--blue", "b1", "--account", "svc:1001")
	if r := f.run("name", "add", wildName, "--blue", "b1", "--account", "svc:1001", "--random", "1"); r.code != 1 || r.err != refused {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if r := f.run("name", "add", "www.apps.example.test", "--mode", "open", "--port", "8080"); r.code != 1 || r.err != refused {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if r := f.run("name", "add", "www.apps.example.test", "--mode", "link", "--socket", "app"); r.code != 1 || r.err != refused {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.must(0, "name", "add", "--door", "--blue", "b1", "--mode", "open", "--port", "8080")
	// A request for a name under it is judged with the same sentence, and approval is refused.
	if got := judgeRequest(req(1, "x.apps.example.test", grant.ModeOpen, 8090, "svc", 1001),
		requestFacts{Zone: testZone, Now: jNow, Under: &grant.Account{Name: "svc", UID: 1001}, UnderOwnAuthority: true}); got != ownAuthRule {
		t.Fatalf("%q", got)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): `request approve` for a name under a wildcard with an authority of its own is refused with the door-only sentence.
func TestRequestUnderOwnAuthorityWildcard(t *testing.T) {
	w := newWorld(t)
	w.must(0, "blue", "wildcard-account", "b1", "--account", w.accountLine("b1", wildAuthority, wildAcct1))
	w.must(0, "name", "add", wildName, "--blue", "b1", "--account", "svc:1001")
	w.publishWildcard("apps", "b1")
	w.res.caa["apps.example.test"] = []CAARecord{secondCAA(wildAcct1, "dns-01")}
	w.must(0, "name", "verify", wildName)
	w.clk.Advance(60e9)
	own := req(1, "x.apps.example.test", grant.ModeOpen, 8090, "svc", 1001)
	w.refresh("b1", func(rp *grant.Report) { rp.Requests = []grant.Request{own} })
	if got := lines(w.must(0, "request", "list").out); len(got) != 1 || got[0] != requestLine("b1", own, ownAuthRule) {
		t.Fatalf("%q", got)
	}
	w.refusedUnchanged("portalgun: refused: the request is not valid: "+ownAuthRule+"\n", "b1", reqID(1))
}
