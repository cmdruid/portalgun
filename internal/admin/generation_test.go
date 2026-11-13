package admin

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

// activeLink adds a link name for blue, publishes its records and verifies it.
func (f *fixture) activeLink(name, blue string) {
	f.t.Helper()
	f.must(0, "name", "add", name, "--blue", blue, "--mode", "link", "--port", "8080", "--account", "svc:1001")
	f.res.publish(name)
	f.withReg(func(r *registry.Registry) {
		b, err := r.GetBlue(blue)
		if err != nil {
			f.t.Fatal(err)
		}
		f.res.caa[name] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + b.Pair.Account + "; validationmethods=tls-alpn-01"}}
	})
	f.must(0, "name", "verify", name)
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

// Proves SPEC §6: a link name removed and added again comes back with a generation it never had, so the private portal ends its links.
func TestNameReAddedGetsNewGeneration(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeLink("a.example.test", "b1")
	if g := f.pushedGeneration("a.example.test"); g != 1 {
		t.Fatalf("first generation %d", g)
	}
	f.must(0, "name", "rm", "a.example.test")
	f.activeLink("a.example.test", "b1")
	if g := f.pushedGeneration("a.example.test"); g != 2 {
		t.Fatalf("second generation %d", g)
	}
}

// Proves SPEC §6: `link revoke --all` raises a link name's generation by one at each run, pushes it, and a name removed and added after that never gets a number used before.
func TestLinkRevokeAll(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeLink("a.example.test", "b1")
	for want := uint64(2); want <= 3; want++ {
		r := f.must(0, "link", "revoke", "--all", "a.example.test")
		if r.out == "" || !strings.Contains(r.out, "every link and session of a.example.test ends when the portal receives the grant") {
			t.Fatalf("%q", r.out)
		}
		if g := f.pushedGeneration("a.example.test"); g != want {
			t.Fatalf("generation %d, want %d", g, want)
		}
	}
	// The flag may follow the name.
	f.must(0, "link", "revoke", "a.example.test", "--all")
	if g := f.pushedGeneration("a.example.test"); g != 4 {
		t.Fatalf("generation %d, want 4", g)
	}
	f.must(0, "name", "rm", "a.example.test")
	f.activeLink("a.example.test", "b1")
	if g := f.pushedGeneration("a.example.test"); g != 5 {
		t.Fatalf("generation %d, want 5", g)
	}
	f.withReg(func(reg *registry.Registry) {
		acts, err := reg.Actions(20)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, a := range acts {
			found = found || a.Text == "link revoke --all a.example.test"
		}
		if !found {
			t.Fatalf("action not recorded: %+v", acts)
		}
	})
}

// Proves SPEC §6: an open name has no links to end, and a name that does not exist is refused, each with a fixed text and status 1.
func TestLinkRevokeRefusals(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeName("o.example.test", "b1")
	before := f.red.pushedBytes()
	r := f.run("link", "revoke", "--all", "o.example.test")
	if r.code != exitFail || r.err != "portalgun: refused: an open name has no links to end\n" || r.out != "" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	r = f.run("link", "revoke", "--all", "nosuch.example.test")
	if r.code != exitFail || r.err != "portalgun: refused: no such red portal, blue portal or name is registered\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a refused command pushed")
	}
}

// Proves SPEC §9: `link revoke` is a usage error without --all, with a second name, or with no subcommand; the admin cannot end a single link.
func TestLinkRevokeUsage(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	for _, args := range [][]string{
		{"link"},
		{"link", "revoke"},
		{"link", "revoke", "a.example.test"},
		{"link", "revoke", "a.example.test", "someid"},
		{"link", "revoke", "--all"},
		{"link", "revoke", "--all", "a.example.test", "b.example.test"},
		{"link", "new", "a.example.test"},
	} {
		if r := f.run(args...); r.code != exitUsage {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
	if r := f.run("link"); !strings.Contains(r.err, "link revoke --all <name>") {
		t.Errorf("usage text lacks the command: %q", r.err)
	}
}

// Proves SPEC §6: when the public host cannot be reached the raised generation is kept as a pending change, and a later push carries it.
func TestLinkRevokeUnreachableThenPush(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeLink("a.example.test", "b1")
	f.tr.inner = transportFunc(func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("down") })
	r := f.run("link", "revoke", "--all", "a.example.test")
	if r.code != exitPending || !strings.Contains(r.out, "pending") || !strings.Contains(r.out, "portalgun push") ||
		!strings.Contains(r.out, "every link and session of a.example.test ends") {
		t.Fatalf("%d %q", r.code, r.out)
	}
	f.withReg(func(reg *registry.Registry) {
		red, _ := reg.GetRed("r1")
		n, _ := reg.GetName("a.example.test")
		if !red.Pending || n.Generation != 2 {
			t.Fatalf("%+v %+v", red, n)
		}
	})
	if g := f.pushedGeneration("a.example.test"); g != 1 {
		t.Fatalf("red already holds generation %d", g)
	}
	f.tr.inner = f.red
	f.must(0, "push")
	if g := f.pushedGeneration("a.example.test"); g != 2 {
		t.Fatalf("generation %d, want 2", g)
	}
}
