package admin

import (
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
