package admin

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// Proves SPEC §6: a link name removed and added again comes back with a generation it never had, so the private portal ends its links.
func TestNameReAddedGetsNewGeneration(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	at := f.clk.Now().Unix()
	f.activeLink("a.example.test", "b1")
	first := f.pushedGeneration("a.example.test")
	f.wantNewGeneration(first, nil, at)
	f.must(0, "name", "rm", "a.example.test")
	at = f.clk.Now().Unix()
	f.activeLink("a.example.test", "b1")
	f.wantNewGeneration(f.pushedGeneration("a.example.test"), []uint64{first}, at)
}

// Proves SPEC §6: `link revoke --all` raises a link name's generation above every one it had at each run, pushes it, and a name removed and added after that never gets a number used before.
func TestLinkRevokeAll(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeLink("a.example.test", "b1")
	seen := []uint64{f.pushedGeneration("a.example.test")}
	for i := 0; i < 2; i++ {
		at := f.clk.Now().Unix()
		r := f.must(0, "link", "revoke", "--all", "a.example.test")
		if r.out == "" || !strings.Contains(r.out, "every link and session of a.example.test ends when the portal receives the grant") {
			t.Fatalf("%q", r.out)
		}
		g := f.pushedGeneration("a.example.test")
		f.wantNewGeneration(g, seen, at)
		seen = append(seen, g)
	}
	// The flag may follow the name.
	at := f.clk.Now().Unix()
	f.must(0, "link", "revoke", "a.example.test", "--all")
	g := f.pushedGeneration("a.example.test")
	f.wantNewGeneration(g, seen, at)
	seen = append(seen, g)
	f.must(0, "name", "rm", "a.example.test")
	at = f.clk.Now().Unix()
	f.activeLink("a.example.test", "b1")
	f.wantNewGeneration(f.pushedGeneration("a.example.test"), seen, at)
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
	first := f.pushedGeneration("a.example.test")
	f.clk.Advance(time.Minute)
	at := f.clk.Now().Unix()
	f.tr.inner = transportFunc(func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("down") })
	r := f.run("link", "revoke", "--all", "a.example.test")
	if r.code != exitPending || !strings.Contains(r.out, "pending") || !strings.Contains(r.out, "portalgun push") ||
		!strings.Contains(r.out, "every link and session of a.example.test ends") {
		t.Fatalf("%d %q", r.code, r.out)
	}
	var raised uint64
	f.withReg(func(reg *registry.Registry) {
		red, _ := reg.GetRed("r1")
		n, _ := reg.GetName("a.example.test")
		if !red.Pending || n.Generation <= first {
			t.Fatalf("%+v %+v", red, n)
		}
		raised = n.Generation
	})
	f.wantNewGeneration(raised, []uint64{first}, at)
	if g := f.pushedGeneration("a.example.test"); g != first {
		t.Fatalf("red already holds generation %d", g)
	}
	f.tr.inner = f.red
	f.must(0, "push")
	if g := f.pushedGeneration("a.example.test"); g != raised {
		t.Fatalf("generation %d, want %d", g, raised)
	}
}

// restoreDir replaces the admin directory with the copy at from, as
// restoring a backup does.
func (f *fixture) restoreDir(from string) {
	f.t.Helper()
	if err := os.RemoveAll(f.dir); err != nil {
		f.t.Fatal(err)
	}
	if err := os.CopyFS(f.dir, os.DirFS(from)); err != nil {
		f.t.Fatal(err)
	}
	err := filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o700)
		}
		return os.Chmod(p, 0o600)
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

// backupDir copies the admin directory aside and returns where.
func (f *fixture) backupDir() string {
	f.t.Helper()
	to := filepath.Join(f.t.TempDir(), "backup")
	if err := os.CopyFS(to, os.DirFS(f.dir)); err != nil {
		f.t.Fatal(err)
	}
	return to
}

// Proves SPEC §6: after the admin directory is restored from a backup taken before `link revoke --all`, revoking again and taking over pushes a generation above the one pushed before the restore, so the private portal ends every link as the command says.
func TestRestoredRegistryRevokeAgain(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeLink("a.example.test", "b1")
	bak := f.backupDir()
	f.clk.Advance(time.Hour)
	f.must(0, "link", "revoke", "--all", "a.example.test")
	before := f.pushedGeneration("a.example.test")
	f.clk.Advance(time.Hour)
	f.restoreDir(bak)
	// The public host holds a statement the restored registry did not sign: the push is held back until taken over.
	at := f.clk.Now().Unix()
	f.must(exitPending, "link", "revoke", "--all", "a.example.test")
	if r := f.runIn("take over\n", "push", "--take-over"); r.code != 0 {
		t.Fatalf("take-over: %d %q %q", r.code, r.out, r.err)
	}
	after := f.pushedGeneration("a.example.test")
	if after <= before {
		t.Fatalf("pushed generation %d after the restore, %d before it", after, before)
	}
	f.wantNewGeneration(after, []uint64{before}, at)
}

// Proves SPEC §6: after the admin directory is restored from a backup taken before `link revoke --all`, removing the name and adding it again gives a generation above the one pushed before the restore.
func TestRestoredRegistryReAdd(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeLink("a.example.test", "b1")
	bak := f.backupDir()
	f.clk.Advance(time.Hour)
	f.must(0, "link", "revoke", "--all", "a.example.test")
	before := f.pushedGeneration("a.example.test")
	f.clk.Advance(time.Hour)
	f.restoreDir(bak)
	f.must(exitPending, "name", "rm", "a.example.test")
	f.must(0, "name", "add", "a.example.test", "--blue", "b1", "--mode", "link", "--port", "8080", "--account", "svc:1001")
	if r := f.run("name", "verify", "a.example.test"); r.code != exitPending {
		t.Fatalf("verify: %d %q %q", r.code, r.out, r.err)
	}
	if r := f.runIn("take over\n", "push", "--take-over"); r.code != 0 {
		t.Fatalf("take-over: %d %q %q", r.code, r.out, r.err)
	}
	after := f.pushedGeneration("a.example.test")
	if after <= before {
		t.Fatalf("pushed generation %d after the restore, %d before it", after, before)
	}
}

// Proves SPEC §6: two runs of `link revoke --all` in the same second push two different generations, the second above the first.
func TestLinkRevokeTwiceInOneSecond(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.activeLink("a.example.test", "b1")
	f.must(0, "link", "revoke", "--all", "a.example.test")
	first := f.pushedGeneration("a.example.test")
	f.must(0, "link", "revoke", "--all", "a.example.test")
	if second := f.pushedGeneration("a.example.test"); second <= first {
		t.Fatalf("generations %d then %d", first, second)
	}
}
