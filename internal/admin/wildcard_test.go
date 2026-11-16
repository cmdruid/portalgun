package admin

import (
	"context"
	"io"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

const wildName = "*.apps.example.test"

// pcg is a source of random bytes that a test can repeat.
type pcg struct{ r *rand.Rand }

func newPCG(seed uint64) *pcg { return &pcg{rand.New(rand.NewPCG(seed, 7))} }

func (p *pcg) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = byte(p.r.Uint32())
	}
	return len(b), nil
}

var _ io.Reader = (*pcg)(nil)

// accountOf is the authority account of blue b.
func (f *fixture) accountOf(b string) string {
	f.t.Helper()
	var acct string
	f.withReg(func(r *registry.Registry) {
		bl, err := r.GetBlue(b)
		if err != nil {
			f.t.Fatal(err)
		}
		acct = bl.Pair.Account
	})
	return acct
}

func wildcardCAA(acct string) CAARecord {
	return CAARecord{Tag: "issue", Value: testAuthority + "; accounturi=" + acct + "; validationmethods=dns-01"}
}

// publishWildcard makes the three records of the wildcard of label right: a
// probe name under it has the tunnel's address, its challenge name is
// delegated to the tunnel name, and its CAA is the one printed.
func (f *fixture) publishWildcard(label, blue string) {
	f.t.Helper()
	ip := netip.MustParseAddr("192.0.2.7")
	base := label + "." + testZone
	f.res.addrs["tunnel."+testZone] = []netip.Addr{ip}
	f.res.addrs["probe."+base] = []netip.Addr{ip}
	f.res.challenge[base] = []string{"tunnel." + testZone}
	f.res.caa[base] = []CAARecord{wildcardCAA(f.accountOf(blue))}
}

// wildFixture is a red and two blue machines, b1 and b2, with a wildcard
// of b1 that has been added but not verified.
func wildFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.addBlue("b2")
	f.rng = newPCG(1)
	return f
}

// Proves SPEC §8: a wildcard is added pending with three records printed, its random names come from the source of random bytes the run was given, and it is not in any grant.
func TestWildcardAddPrintsThreeRecords(t *testing.T) {
	f := wildFixture(t)
	r := f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "3", "--ports", "5000-5009")
	src := newPCG(1)
	var want []string
	for i := 0; i < 3; i++ {
		l, err := names.RandomLabel(src, names.RandomNameLen)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, l+".apps.example.test")
	}
	slices.Sort(want)
	lines := []string{
		"Add these three records:",
		"*.apps.example.test. A/AAAA <the same address records as tunnel.example.test.>",
		"_acme-challenge.apps.example.test. NS tunnel.example.test.",
		`apps.example.test. CAA 0 issue "` + testAuthority + "; accounturi=" + f.accountOf("b1") + `; validationmethods=dns-01"`,
		"The wildcard is pending until `portalgun verify` finds them.",
		"Warning: once the wildcard is active, a service that trusts local callers is exposed to the whole internet through any public portal under it.",
	}
	lines = append(lines, want...)
	lines = append(lines, "Next: portalgun verify '*.apps.example.test'")
	if got := strings.Split(strings.TrimSuffix(r.out, "\n"), "\n"); !slices.Equal(got, lines) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(lines, "\n"))
	}
	l := f.must(0, "list").out
	if !strings.Contains(l, "*.apps.example.test\tb1\t-\t5000-5009\tsvc:1001\tpending\n") {
		t.Fatalf("%q", l)
	}
	for _, n := range want {
		if !strings.Contains(l, n+"\tb1\tpublic\t5000-5009\tsvc:1001\tpending\n") {
			t.Fatalf("%s: %q", n, l)
		}
	}
	// Proves SPEC §8: a pending wildcard and its names are in no grant.
	p := f.red.open(f.adminKey)
	for _, g := range p.Grants {
		if g.Grant.Wildcard != "" || len(g.Grant.Entries) != 0 {
			t.Fatalf("%+v", g.Grant)
		}
	}
}

// Proves SPEC §8: run again on a wildcard, --random adds names to its block and prints the new ones, one a line; the block may be repeated but not changed, and the machine and account must be the wildcard's.
func TestWildcardAddMoreRandomNames(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "2", "--ports", "5000-5009")
	r := f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "2")
	got := lines(r.out)
	if len(got) != 2 || !(strings.HasSuffix(got[0], ".apps.example.test") && strings.HasSuffix(got[1], ".apps.example.test")) || got[0] >= got[1] {
		t.Fatalf("%q", r.out)
	}
	if r := f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "1", "--ports", "5000-5009"); len(lines(r.out)) != 1 {
		t.Fatalf("%q", r.out)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"b1", "--label", "apps", "--account", "svc:1001", "--random", "1", "--ports", "6000-6009"},
			"portalgun: refused: registry: invalid: the wildcard's port block is another one\n"},
		{[]string{"b2", "--label", "apps", "--account", "svc:1001", "--random", "1"}, "portalgun: " + msgWildcardOther + "\n"},
		{[]string{"b1", "--label", "apps", "--account", "svc:1002", "--random", "1"}, "portalgun: " + msgWildcardOther + "\n"},
		// Proves SPEC §8: a wildcard that exists is not added again without more names.
		{[]string{"b1", "--label", "apps", "--account", "svc:1001"}, "portalgun: refused: registry: already exists: this wildcard is registered\n"},
	} {
		if r := f.run(append([]string{"machine", "wildcard"}, c.args...)...); r.code != 1 || r.err != c.want || r.out != "" {
			t.Errorf("%v: exit %d %q %q", c.args, r.code, r.out, r.err)
		}
	}
}

// Proves SPEC §8: each refusal of `machine wildcard` or `open --name` under a wildcard has its fixed sentence and its exit status, and changes nothing.
func TestWildcardAddRefusals(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "open", "--on", "b2", "--to", "port:5005", "--access", "public", "--name", "shop")
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "1", "--ports", "5100-5109")
	f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "public", "--name", "known.apps")
	before := f.must(0, "list").out
	const (
		inv    = "portalgun: refused: registry: invalid: "
		exists = "portalgun: refused: registry: already exists: "
	)
	rows := []struct {
		name string
		args []string
		code int
		want string
	}{
		// Proves SPEC §8: a machine holds at most one wildcard.
		{"second wildcard", []string{"machine", "wildcard", "b1", "--label", "more", "--account", "svc:1001"}, 1,
			exists + "a machine holds at most one wildcard\n"},
		// Proves SPEC §8: a wildcard's label is never a static name's word, in either order.
		{"label of a static name", []string{"machine", "wildcard", "b2", "--label", "shop", "--account", "svc:1001"}, 1,
			exists + "a static name has this label\n"},
		{"static name of a label", []string{"open", "--on", "b2", "--to", "port:80", "--access", "public", "--name", "apps"}, 1,
			exists + "this label is a wildcard's\n"},
		// Proves SPEC §8: an account is required for a wildcard.
		{"no account", []string{"machine", "wildcard", "b2", "--label", "other"}, 1, "portalgun: " + msgNoWildAccount + "\n"},
		{"root account", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "root:0"}, 1,
			inv + "a name's account is a valid account name, not root or nobody, with a uid that is not 0 or 65534\n"},
		// Proves SPEC §8: a wildcard is one label under the zone and not reserved.
		{"reserved", []string{"machine", "wildcard", "b2", "--label", "tunnel", "--account", "svc:1001"}, 1,
			inv + "a reserved label cannot be a wildcard's\n"},
		{"two labels", []string{"machine", "wildcard", "b2", "--label", "a.b", "--account", "svc:1001"}, 1,
			inv + "a wildcard is *. and one label directly under its gateway's zone\n"},
		// Proves SPEC §8: a port block is within 1024 to 65535 of at most 1024 ports, first not above last, and holds no port another name leads to.
		{"block below the bound", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--random", "1", "--ports", "1000-1100"}, 1,
			inv + "a port block is within 1024 to 65535\n"},
		{"block above the bound", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--random", "1", "--ports", "65000-65536"}, 1,
			inv + "a port block is within 1024 to 65535\n"},
		{"block too large", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--random", "1", "--ports", "2000-3024"}, 1,
			inv + "a port block holds at most 1024 ports\n"},
		{"block upside down", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--random", "1", "--ports", "3000-2000"}, 1,
			inv + "a port block's first port is not above its last\n"},
		{"block holding a name's port", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--random", "1", "--ports", "5000-5009"}, 1,
			inv + "a port block holds a port that another name of this machine leads to\n"},
		// Proves SPEC §8: no later name of the machine may take a port inside the block.
		{"static port in the block", []string{"open", "--on", "b1", "--to", "port:5105", "--access", "public", "--name", "late"}, 1,
			inv + "a port inside the port block of the machine's random names cannot be used\n"},
		{"fixed port in the block", []string{"open", "--on", "b1", "--to", "port:5100", "--access", "public", "--name", "late.apps"}, 1,
			inv + "a port inside the port block of the machine's random names cannot be used\n"},
		// Proves SPEC §8: a wildcard has at most 256 random names.
		{"more than 256", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--random", "257", "--ports", "7000-7999"}, 1,
			inv + "a wildcard has at most 256 random names\n"},
		// Proves SPEC §8: a fixed name takes no --account: the wildcard decides.
		{"fixed with account", []string{"open", "--on", "b1", "--to", "port:80", "--access", "public", "--name", "late.apps", "--account", "svc:1001"}, 1, "portalgun: " + msgFixedGiven + "\n"},
		// Proves SPEC §9 ("Proposed for phase L"): a portal under a wildcard is opened on the wildcard's machine, else a fixed refusal.
		{"fixed on another machine", []string{"open", "--on", "b2", "--to", "port:80", "--access", "public", "--name", "late.apps"}, 1, "portalgun: " + msgWildcardMachine + "\n"},
		// Proves SPEC §8: a fixed name stands under a label the machine holds.
		{"fixed under a label not held", []string{"open", "--on", "b1", "--to", "port:80", "--access", "public", "--name", "late.other"}, 1, "portalgun: refused: registry: invalid: a name is exactly one label directly under its gateway's zone\n"},
		{"fixed twice", []string{"open", "--on", "b1", "--to", "port:8081", "--access", "public", "--name", "known.apps"}, 1, "portalgun: " + "refused: registry: already exists: this name is registered\n"},
		{"fixed in a mode of no phase", []string{"open", "--on", "b1", "--to", "port:80", "--access", "key", "--name", "late.apps"}, 2, ""},
		// Proves SPEC §8: a wildcard takes no mode and no port, and --ports goes with --random.
		{"wildcard with access", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--access", "public"}, 2, ""},
		{"ports alone", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--ports", "5000-5009"}, 2, ""},
		{"random of none", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--random", "0"}, 2, ""},
		{"first random needs ports", []string{"machine", "wildcard", "b2", "--label", "other", "--account", "svc:1001", "--random", "1"}, 1,
			inv + "a port block is needed for the first random names\n"},
	}
	for _, row := range rows {
		r := f.run(row.args...)
		if r.code != row.code {
			t.Errorf("%s: exit %d, want %d\n%s", row.name, r.code, row.code, r.all())
			continue
		}
		if row.code == 1 && (r.err != row.want || r.out != "") {
			t.Errorf("%s: %q %q, want %q", row.name, r.out, r.err, row.want)
		}
		if row.code == 1 {
			if after := f.must(0, "list").out; after != before {
				t.Errorf("%s: names changed:\n%s", row.name, after)
			}
		}
	}
}

// Proves SPEC §8: a wildcard stays pending until its three records are right, each record's absence or difference refusing with its own fixed text, and the delegation is not satisfied by a wildcard address record answering for the challenge name.
func TestWildcardVerifyRefusals(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	ip := netip.MustParseAddr("192.0.2.7")
	other := netip.MustParseAddr("192.0.2.99")
	acct := f.accountOf("b1")
	rows := []struct {
		name string
		mut  func()
		want string
	}{
		{"nothing published", func() {}, msgNoWildAddress},
		{"addresses differ", func() {
			f.res.addrs["tunnel."+testZone] = []netip.Addr{ip}
			f.res.addrs["probe.apps."+testZone] = []netip.Addr{other}
		}, msgWildDiffer},
		{"tunnel not looked up", func() {
			f.res.addrs["probe.apps."+testZone] = []netip.Addr{ip}
			f.res.addrErr["tunnel."+testZone] = ErrLookup
		}, msgTunnelLook},
		// Proves SPEC §8: the wildcard's own address record answering for the challenge name is not a delegation.
		{"no delegation, covered by the wildcard record", func() {
			delete(f.res.addrErr, "tunnel."+testZone)
			f.res.addrs["_acme-challenge.apps."+testZone] = []netip.Addr{ip}
		}, msgNoDelegation},
		{"delegation to no such name", func() { f.res.challengeErr["apps."+testZone] = ErrNoSuchName }, msgNoDelegation},
		{"delegation elsewhere", func() {
			delete(f.res.challengeErr, "apps."+testZone)
			f.res.challenge["apps."+testZone] = []string{"ns1.example.test"}
		}, msgWrongDelegation},
		{"delegation to the tunnel and another", func() {
			f.res.challenge["apps."+testZone] = []string{"ns1.example.test", "tunnel." + testZone}
		}, msgWrongDelegation},
		{"delegation lookup failed", func() { f.res.challengeErr["apps."+testZone] = ErrLookup }, msgLookup},
		{"no CAA", func() {
			delete(f.res.challengeErr, "apps."+testZone)
			f.res.challenge["apps."+testZone] = []string{"tunnel." + testZone}
		}, msgNoCAA},
		{"two CAA", func() { f.res.caa["apps."+testZone] = []CAARecord{wildcardCAA(acct), wildcardCAA(acct)} }, msgManyCAA},
		{"the static name's CAA", func() { f.res.caa["apps."+testZone] = []CAARecord{goodCAA()} }, msgWrongCAA},
		{"another account's CAA", func() { f.res.caa["apps."+testZone] = []CAARecord{wildcardCAA("https://ca.example.test/acct/99")} }, msgWrongCAA},
		{"CAA with the other method beside", func() {
			f.res.caa["apps."+testZone] = []CAARecord{wildcardCAA(acct), {Tag: "issue", Value: testAuthority + "; accounturi=" + acct + "; validationmethods=tls-alpn-01"}}
		}, msgManyCAA},
		{"unvouched", func() {
			f.res.caa["apps."+testZone] = []CAARecord{wildcardCAA(acct)}
			f.res.addrErr["probe.apps."+testZone] = ErrNotValidated
		}, msgUnvouched},
	}
	for _, row := range rows {
		row.mut()
		r := f.run("verify", wildName)
		want := "portalgun: portal " + wildName + " stays pending: " + row.want + "\nportalgun: " + msgEarlyAnswer + "\n"
		if row.want == msgUnvouched {
			want = "portalgun: portal " + wildName + " stays pending: " + row.want + "\nportalgun: " + msgEarlyAnswer + "\n"
		}
		if r.code != 1 || r.out != "" || r.err != want {
			t.Fatalf("%s: exit %d\nstdout: %q\nstderr: %q\nwant:   %q", row.name, r.code, r.out, r.err, want)
		}
		if l := f.must(0, "list").out; !strings.Contains(l, "\tpending\n") || strings.Contains(l, "\tactive\n") {
			t.Fatalf("%s: %q", row.name, l)
		}
	}
	delete(f.res.addrErr, "probe.apps."+testZone)
	r := f.must(0, "verify", wildName)
	if !strings.HasPrefix(r.out, "portal "+wildName+" is active\n0 portals under it are active with it\n") {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §8: fixed names and random names are pending with their wildcard and active with it, and a name added under an active wildcard is active at once; the pushed grant carries the wildcard's label and account, the fixed entries with no account of their own, and one random entry with its names and block.
func TestWildcardGrantAndActivation(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "open", "--on", "b1", "--to", "port:9000", "--access", "public", "--name", "shop", "--account", "other:1002")
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "2", "--ports", "5000-5009")
	r := f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "link", "--name", "www.apps")
	if !strings.Contains(r.out, "The portal is pending with its wildcard *.apps.example.test: it needs no DNS records") ||
		!strings.Contains(r.out, "the account svc makes") {
		t.Fatalf("%q", r.out)
	}
	added := f.clk.Now().Unix()
	f.must(0, "open", "--on", "b1", "--to", "port:8081", "--access", "public", "--name", "api.apps")
	l := f.must(0, "list").out
	for _, want := range []string{
		"www.apps.example.test\tb1\tlink\tport 8080\tsvc:1001\tpending\n",
		"api.apps.example.test\tb1\tpublic\tport 8081\tsvc:1001\tpending\n",
	} {
		if !strings.Contains(l, want) {
			t.Fatalf("%q", l)
		}
	}
	// Nothing under a pending wildcard can be verified on its own.
	if r := f.run("verify", "www.apps.example.test"); r.code != 1 || r.err != "portalgun: "+msgUnderWildcard+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.publishWildcard("apps", "b1")
	f.res.publish("shop.example.test")
	f.res.caa["shop.example.test"] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + f.accountOf("b1") + "; validationmethods=tls-alpn-01"}}
	f.must(0, "verify", "shop.example.test")
	r = f.must(0, "verify", wildName)
	if !strings.Contains(r.out, "4 portals under it are active with it") || !strings.Contains(r.out, "gateway r1: accepted") {
		t.Fatalf("%q", r.out)
	}
	p := f.red.open(f.adminKey)
	var g *grant.Grant
	for i := range p.Grants {
		if p.Grants[i].Grant.Portal == "b1" {
			g = p.Grants[i].Grant
		}
	}
	if g == nil || g.Wildcard != "apps" || g.WildcardAccount == nil || *g.WildcardAccount != (grant.Account{Name: "svc", UID: 1001}) {
		t.Fatalf("%+v", g)
	}
	if len(g.Entries) != 4 {
		t.Fatalf("%+v", g.Entries)
	}
	api, shop, www, rnd := g.Entries[0], g.Entries[1], g.Entries[2], g.Entries[3]
	if api.Kind != grant.KindFixed || api.Name != "api.apps.example.test" || api.Mode != grant.ModeOpen || api.Port != 8081 || api.Account != nil || api.Generation != 0 {
		t.Fatalf("%+v", api)
	}
	// The generation of a link name is the time the name was added.
	if www.Kind != grant.KindFixed || www.Name != "www.apps.example.test" || www.Mode != grant.ModeLink || www.Port != 8080 || www.Account != nil || www.Generation == 0 || www.Generation > uint64(added) {
		t.Fatalf("%+v", www)
	}
	if shop.Kind != grant.KindStatic || shop.Name != "shop.example.test" || shop.Account == nil || shop.Account.Name != "other" {
		t.Fatalf("%+v", shop)
	}
	if rnd.Kind != grant.KindRandom || len(rnd.Names) != 2 || rnd.FirstPort != 5000 || rnd.LastPort != 5009 || rnd.Name != "" || rnd.Port != 0 {
		t.Fatalf("%+v", rnd)
	}
	// A fixed name added now is active at once and pushed.
	r = f.must(0, "open", "--on", "b1", "--to", "port:8082", "--access", "public", "--name", "late.apps")
	if !strings.Contains(r.out, "The portal is active at once: its wildcard *.apps.example.test is active") || !strings.Contains(r.out, "gateway r1: accepted") {
		t.Fatalf("%q", r.out)
	}
	if got := f.red.open(f.adminKey); !slices.ContainsFunc(got.Grants, func(pg grant.PushedGrant) bool {
		return slices.ContainsFunc(pg.Grant.Entries, func(e grant.Entry) bool { return e.Name == "late.apps.example.test" })
	}) {
		t.Fatal("the new name is not in the pushed grant")
	}
	// So are random names added to it, and they are printed, one a line.
	r = f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "1")
	if len(lines(r.out)) != 2 || !strings.Contains(r.out, "gateway r1: accepted") {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §8: close takes a random name in full, a fixed name by its name, and a wildcard with everything under it, which holds the label back as a static name is held back and narrows it to the machine that held it.
func TestWildcardRemoval(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "2", "--ports", "5000-5009")
	f.must(0, "open", "--on", "b1", "--to", "port:8080", "--access", "public", "--name", "www.apps")
	f.must(0, "open", "--on", "b1", "--to", "port:8081", "--access", "public", "--name", "api.apps")
	f.publishWildcard("apps", "b1")
	f.must(0, "verify", wildName)
	var random []string
	f.withReg(func(r *registry.Registry) {
		all, _ := r.ListNames("b1")
		for _, n := range all {
			if n.Kind == registry.KindRandom {
				random = append(random, n.Name)
			}
		}
	})
	grantEntries := func() []grant.Entry {
		for _, g := range f.red.open(f.adminKey).Grants {
			if g.Grant.Portal == "b1" {
				return g.Grant.Entries
			}
		}
		return nil
	}
	// A random name in full removes that one.
	r := f.must(0, "close", random[0])
	if !strings.Contains(r.out, "portal "+random[0]+" closed\n") || !strings.Contains(r.out, "gateway r1: accepted") || strings.Contains(r.out, "remove this record") {
		t.Fatalf("%q", r.out)
	}
	if e := grantEntries(); len(e) != 3 || len(e[2].Names) != 1 || e[2].Names[0] != random[1] {
		t.Fatalf("%+v", e)
	}
	// A fixed name removes that one.
	r = f.must(0, "close", "www.apps.example.test")
	if !strings.Contains(r.out, "portal www.apps.example.test closed\n") || strings.Contains(r.out, "remove this record") {
		t.Fatalf("%q", r.out)
	}
	if e := grantEntries(); len(e) != 2 || e[0].Name != "api.apps.example.test" {
		t.Fatalf("%+v", e)
	}
	// The wildcard removes everything under it and prints its three records.
	r = f.must(0, "close", wildName)
	acct := f.accountOf("b1")
	want := []string{
		"portal *.apps.example.test closed",
		"2 portals under it are gone with it",
		"remove this record from DNS: *.apps.example.test. A/AAAA <the same address records as tunnel.example.test.>",
		"remove this record from DNS: _acme-challenge.apps.example.test. NS tunnel.example.test.",
		`remove this record from DNS: apps.example.test. CAA 0 issue "` + testAuthority + "; accounturi=" + acct + `; validationmethods=dns-01"`,
		msgBackup,
		"gateway r1: accepted",
	}
	if got := lines(r.out); !slices.Equal(got, want) {
		t.Fatalf("got:\n%s", strings.Join(got, "\n"))
	}
	if e := grantEntries(); len(e) != 0 {
		t.Fatalf("%+v", e)
	}
	if l := f.must(0, "list").out; l != "" {
		t.Fatalf("%q", l)
	}
	// Held back: only the machine that held it may have the label again.
	if r := f.run("machine", "wildcard", "b2", "--label", "apps", "--account", "svc:1001"); r.code != 1 ||
		r.err != "portalgun: refused: this name was held by another machine and is held back\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if r := f.run("open", "--on", "b2", "--to", "port:80", "--access", "public", "--name", "apps"); r.code != 1 ||
		r.err != "portalgun: refused: this name was held by another machine and is held back\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	// A wildcard that was only pending leaves nothing behind.
	r = f.must(0, "close", wildName)
	if r.out != "portal *.apps.example.test was pending and is gone\n0 portals under it are gone with it\n" {
		t.Fatalf("%q", r.out)
	}
}

// Proves SPEC §8: approve of a name under the machine's wildcard works only for the wildcard's account, then does what open does for a fixed name, and the name is active at once; another account's request is not valid.
func TestRequestUnderWildcard(t *testing.T) {
	w := newWorld(t)
	w.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	w.publishWildcard("apps", "b1")
	w.must(0, "verify", wildName)
	w.clk.Advance(60e9)
	own := req(1, "x.apps.example.test", grant.ModeOpen, 8090, "svc", 1001)
	linkOwn := req(2, "y.apps.example.test", grant.ModeLink, 8081, "svc", 1001)
	stranger := req(3, "z.apps.example.test", grant.ModeOpen, 8082, "other", 1002)
	deeper := req(4, "a.b.apps.example.test", grant.ModeOpen, 8083, "svc", 1001)
	w.refresh("b1", func(rp *grant.Report) { rp.Requests = []grant.Request{own, linkOwn, stranger, deeper} })
	got := lines(w.must(0, "requests").out)
	slices.Sort(got)
	want := []string{
		requestLine("b1", own, ""),
		requestLine("b1", linkOwn, ""),
		requestLine("b1", stranger, reasonNotWildcards),
		requestLine("b1", deeper, "a fixed name must stand under a wildcard that is registered"),
	}
	slices.Sort(want)
	// A name two labels under the wildcard is not under it: it is judged as a static name.
	want[slices.Index(want, requestLine("b1", deeper, "a fixed name must stand under a wildcard that is registered"))] =
		requestLine("b1", deeper, "a name is exactly one label directly under its gateway's zone")
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	r := w.must(0, "approve", "b1/"+reqID(1), "--yes")
	if !strings.HasPrefix(r.out, strings.Join(approvalLines("b1", own, 0), "\n")+"\n") ||
		!strings.Contains(r.out, "The portal is active at once: its wildcard *.apps.example.test is active") ||
		!strings.Contains(r.out, "gateway r1: accepted") {
		t.Fatalf("%q", r.out)
	}
	if l := w.must(0, "list").out; !strings.Contains(l, "x.apps.example.test\tb1\tpublic\tport 8090\tsvc:1001\tactive\n") {
		t.Fatalf("%q", l)
	}
	r = w.must(0, "approve", "b1/"+reqID(2), "--yes")
	if !strings.Contains(r.out, "the account svc makes") {
		t.Fatalf("%q", r.out)
	}
	w.refusedUnchanged("portalgun: refused: the request is not valid: "+reasonNotWildcards+"\n", "b1", reqID(3))
}

// Proves SPEC §8: check compares, for each active wildcard, its CAA records and its delegation's name servers with what the registry expects, one finding for each difference.
func TestCheckWildcardDNS(t *testing.T) {
	setup := func() *world {
		w := newWorld(t)
		w.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001", "--random", "1", "--ports", "5000-5009")
		w.must(0, "open", "--on", "b1", "--to", "port:8090", "--access", "public", "--name", "www.apps")
		w.publishWildcard("apps", "b1")
		w.must(0, "verify", wildName)
		w.refresh("b1", nil)
		return w
	}
	rows := []struct {
		name string
		mut  func(w *world)
		want []string
	}{
		{"healthy", func(w *world) {}, nil},
		{"changed CAA", func(w *world) {
			w.res.caa["apps."+testZone] = []CAARecord{{Tag: "issue", Value: "evil.example.test"}}
		}, []string{"portal " + wildName + ": " + msgWrongCAA}},
		{"another account beside", func(w *world) {
			w.res.caa["apps."+testZone] = append(w.res.caa["apps."+testZone], wildcardCAA("https://ca.example.test/acct/99"))
		}, []string{"portal " + wildName + ": " + msgManyCAA}},
		{"changed name server", func(w *world) {
			w.res.challenge["apps."+testZone] = []string{"ns1.example.test"}
		}, []string{"portal " + wildName + ": " + msgWrongDelegation}},
		{"delegation gone", func(w *world) { delete(w.res.challenge, "apps."+testZone) },
			[]string{"portal " + wildName + ": " + msgNoDelegation}},
		{"both", func(w *world) {
			w.res.caa["apps."+testZone] = nil
			w.res.challenge["apps."+testZone] = []string{"ns1.example.test", "tunnel." + testZone}
		}, []string{"portal " + wildName + ": " + msgNoCAA, "portal " + wildName + ": " + msgWrongDelegation}},
		{"lookup failed", func(w *world) { w.res.challengeErr["apps."+testZone] = ErrLookup },
			[]string{"portal " + wildName + ": " + msgLookup}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			w := setup()
			w.wantCheck()
			row.mut(w)
			w.wantCheck(row.want...)
		})
	}
}

// Proves SPEC §8: the grant's entries are built from the active names only, static and fixed names in ascending order with the wildcard's label and account, and one random entry last.
func TestGrantEntries(t *testing.T) {
	acct := &grant.Account{Name: "svc", UID: 1001}
	act := []registry.Name{
		{Name: wildName, Kind: registry.KindWildcard, Account: acct, BlockFirst: 5000, BlockLast: 5009},
		{Name: "zzz.example.test", Kind: registry.KindStatic, Mode: grant.ModeOpen, Port: 80, Account: &grant.Account{Name: "o", UID: 5}},
		{Name: "bbb.apps.example.test", Kind: registry.KindFixed, Mode: grant.ModeLink, Port: 81, Generation: 4},
		{Name: "bbbbbbbbbbbbbbbb.apps.example.test", Kind: registry.KindRandom},
		{Name: "aaaaaaaaaaaaaaaa.apps.example.test", Kind: registry.KindRandom},
		{Name: "aaa.apps.example.test", Kind: registry.KindFixed, Mode: grant.ModeOpen, Port: 82},
	}
	entries, label, wa := grantEntries(act, false)
	if label != "apps" || wa == nil || *wa != *acct || wa == acct {
		t.Fatalf("%q %+v", label, wa)
	}
	if len(entries) != 4 || entries[0].Name != "aaa.apps.example.test" || entries[1].Name != "bbb.apps.example.test" ||
		entries[2].Name != "zzz.example.test" || entries[3].Kind != grant.KindRandom ||
		!slices.Equal(entries[3].Names, []string{"aaaaaaaaaaaaaaaa.apps.example.test", "bbbbbbbbbbbbbbbb.apps.example.test"}) ||
		entries[3].FirstPort != 5000 || entries[3].LastPort != 5009 ||
		entries[0].Account != nil || entries[1].Account != nil || entries[1].Generation != 4 || entries[2].Account == nil {
		t.Fatalf("%+v", entries)
	}
	if e, l, a := grantEntries(nil, false); len(e) != 0 || e == nil || l != "" || a != nil {
		t.Fatalf("%+v %q %v", e, l, a)
	}
}

// Proves SPEC §8: a resolver that cannot look up a challenge name's delegation leaves a wildcard pending with the lookup text.
func TestWildcardNeedsAChallengeResolver(t *testing.T) {
	f := wildFixture(t)
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	f.publishWildcard("apps", "b1")
	f.res.challenge = nil
	var plain Resolver = plainResolver{f.res}
	var out, errb strings.Builder
	code := Run(context.Background(), Env{
		Dir: f.dir, Clock: f.clk, Resolver: plain, Transport: f.tr, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
	}, []string{"verify", wildName})
	if code != 1 || !strings.Contains(errb.String(), "stays pending: "+msgLookup) {
		t.Fatalf("%d %q", code, errb.String())
	}
}

// plainResolver is a Resolver and nothing more.
type plainResolver struct{ r Resolver }

func (p plainResolver) Addresses(ctx context.Context, n names.Name) ([]netip.Addr, error) {
	return p.r.Addresses(ctx, n)
}
func (p plainResolver) CAA(ctx context.Context, n names.Name) ([]CAARecord, error) {
	return p.r.CAA(ctx, n)
}
func (p plainResolver) NameServers(ctx context.Context, n names.Name) ([]names.Name, error) {
	return p.r.NameServers(ctx, n)
}
func (p plainResolver) DS(ctx context.Context, n names.Name) ([]string, error) { return p.r.DS(ctx, n) }
