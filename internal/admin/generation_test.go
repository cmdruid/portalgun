package admin

import (
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

// activeLink adds a link name for blue, publishes its records and verifies it.
func (f *fixture) activeLink(name, blue string) {
	f.t.Helper()
	f.must(0, "open", "--on", blue, "--to", "port:8080", "--access", "link", "--name", strings.TrimSuffix(name, "."+testZone), "--account", "svc:1001")
	f.res.publish(name)
	f.withReg(func(r *registry.Registry) {
		b, err := r.GetBlue(blue)
		if err != nil {
			f.t.Fatal(err)
		}
		f.res.caa[name] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + b.Pair.Account + "; validationmethods=tls-alpn-01"}}
	})
	f.must(0, "verify", name)
}

// pushedGeneration is the generation of name in the grant red holds now.
func (f *fixture) pushedGeneration(name string) uint64 {
	f.t.Helper()
	for _, g := range f.red.open(f.adminKey).Grants {
		for _, e := range g.Grant.Entries {
			if e.Name == name {
				if e.Mode != grant.ModeLink {
					f.t.Fatalf("entry: %+v", e)
				}
				return e.Generation
			}
		}
	}
	f.t.Fatalf("no entry for the name in the pushed grants")
	return 0
}

// wantNewGeneration fails unless g is above every number in earlier and,
// when the time at (that of the command that gave it) is above them all too,
// equal to it.
func (f *fixture) wantNewGeneration(g uint64, earlier []uint64, at int64) {
	f.t.Helper()
	top := uint64(0)
	for _, e := range earlier {
		if g <= e {
			f.t.Fatalf("generation %d is not above the earlier %d", g, e)
		}
		top = max(top, e)
	}
	if uint64(at) > top && g != uint64(at) {
		f.t.Fatalf("generation %d, want the time %d", g, at)
	}
}

// Proves SPEC §6: a link name removed and added again comes back with a generation it never had, so the private machine ends its links.
func TestNameReAddedGetsNewGeneration(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	at := f.clk.Now().Unix()
	f.activeLink("a.example.test", "b1")
	first := f.pushedGeneration("a.example.test")
	f.wantNewGeneration(first, nil, at)
	f.must(0, "close", "a.example.test")
	at = f.clk.Now().Unix()
	f.activeLink("a.example.test", "b1")
	f.wantNewGeneration(f.pushedGeneration("a.example.test"), []uint64{first}, at)
}

// Proves SPEC §6: this name has no links to end, and a name that does not exist is refused, each with a fixed text and status 1.
func TestLinkRevokeRefusals(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeName("o.example.test", "b1")
	before := f.red.pushedBytes()
	r := f.run("revoke", "o.example.test", "--links")
	if r.code != exitFail || r.err != "portalgun: refused: this portal has no links to end\n" || r.out != "" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	r = f.run("revoke", "nosuch.example.test", "--links")
	if r.code != exitFail || r.err != "portalgun: refused: no such gateway, machine or portal is registered\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a refused command pushed")
	}
}

// Proves SPEC §9: `revoke` is a usage error without a portal, with a second name, with none or more than one of --keys, --links and --all.
// Proves SPEC §9 ("Proposed for phase L"): revoke takes exactly one of --keys, --links and --all (L-9).
func TestLinkRevokeUsage(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	for _, args := range [][]string{
		{"link"},
		{"revoke"},
		{"revoke", "--links"},
		{"revoke", "a.example.test"},
		{"revoke", "a.example.test", "--keys", "--links"},
		{"revoke", "a.example.test", "--all", "--links"},
		{"revoke", "a.example.test", "someid", "--links"},
		{"revoke", "a.example.test", "b.example.test", "--links"},
	} {
		if r := f.run(args...); r.code != exitUsage {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
	if r := f.run("revoke"); !strings.Contains(r.err, "revoke <portal> --keys | --links | --all") {
		t.Errorf("usage text lacks the command: %q", r.err)
	}
}
