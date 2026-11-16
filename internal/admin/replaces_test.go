package admin

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
)

// copyDir copies the admin directory src, files and modes, to dst, as a
// backup taken between two runs would hold it.
func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, info.Mode().Perm())
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// sibling is another admin directory on the same red, clock and resolver as
// f: a restored backup of f's directory, or a registry made afresh.
func (f *fixture) sibling(dir string) *fixture {
	return &fixture{t: f.t, dir: dir, clk: f.clk, res: f.res, tr: f.tr, red: f.red, adminKey: f.adminKey}
}

// portalsInRed returns the names of the machines in the file red holds.
func (f *fixture) portalsInRed() []string {
	f.t.Helper()
	var out []string
	for _, g := range f.red.open(f.adminKey).Grants {
		out = append(out, g.Grant.Portal)
	}
	slices.Sort(out)
	return out
}

// explained reports whether out tells the operator what a push refused
// "held-differs" means, and how to take the host over.
func explained(out string) bool {
	return strings.Contains(out, "gateway r1: pending (the gateway refused the file: held-differs)") &&
		strings.Contains(out, "this is what a registry restored from a backup looks like, or a public host that was set up again by other means") &&
		strings.Contains(out, "`portalgun push --take-over r1` pushes regardless")
}

// Proves SPEC §10: a push that names another statement than the one red holds is refused: a registry restored from a backup cannot push by accident, `check` reports it, and only `push --take-over`, confirmed, brings back what was removed since the backup.
func TestRestoredRegistryCannotPush(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("a")
	f.addBlue("b")
	if got := f.portalsInRed(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("red holds %v", got)
	}
	backup := filepath.Join(t.TempDir(), "backup")
	copyDir(t, f.dir, backup)
	f.clk.Advance(time.Minute)
	f.must(0, "machine", "rm", "b")
	if got := f.portalsInRed(); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("red holds %v after b was removed", got)
	}
	held := f.red.pushedBytes()

	// The backup is restored, and pushes as it would any day.
	f.clk.Advance(time.Minute)
	restored := f.sibling(backup)
	before := f.red.pushes.Load()
	r := restored.run("push")
	if r.code != exitPending || !explained(r.out) ||
		!strings.Contains(r.out, "gateway r1: the public host holds a statement this registry did not sign") {
		t.Fatalf("push from the backup: exit %d\n%s%s", r.code, r.out, r.err)
	}
	if n := f.red.pushes.Load() - before; n != 1 {
		t.Fatalf("%d connections for a refused push", n)
	}
	if !bytes.Equal(f.red.pushedBytes(), held) || !slices.Equal(f.portalsInRed(), []string{"a"}) {
		t.Fatal("red took the restored registry's file: b is back")
	}
	restored.withReg(func(reg *registry.Registry) {
		p, err := reg.GetPush("r1")
		if err != nil || p.Outcome != registry.OutcomeRefused || p.Detail != "held-differs" {
			t.Fatalf("recorded %v %+v", err, p)
		}
	})
	// Proves SPEC §10: `check` reports a push refused held-differs by its word, like any refused push.
	if c := restored.run("check"); !strings.Contains(c.out, "gateway r1: the last push was refused, reported [held-differs]") {
		t.Fatalf("check from the backup: exit %d\n%s%s", c.code, c.out, c.err)
	}

	// Proves SPEC §10: `push --take-over` with anything but the words take over signs and sends nothing.
	for _, typed := range []string{"", "\n", "yes\n", "take over \n", "TAKE OVER\n", "takeover\n", "take  over\n"} {
		before := f.red.pushes.Load()
		var newest int64
		restored.withReg(func(reg *registry.Registry) {
			sg, _ := reg.GetSigning()
			newest = sg.Newest
		})
		r := restored.runIn(typed, "push", "--take-over", "r1")
		if r.code != exitFail || f.red.pushes.Load() != before || !bytes.Equal(f.red.pushedBytes(), held) {
			t.Fatalf("%q: exit %d, %d sent\n%s%s", typed, r.code, f.red.pushes.Load()-before, r.out, r.err)
		}
		restored.withReg(func(reg *registry.Registry) {
			if sg, _ := reg.GetSigning(); sg.Newest != newest {
				t.Fatalf("%q: something was signed", typed)
			}
		})
	}

	// The operator has settled by hand what differs, and takes the host
	// over: what the restored registry says, b among it, is what red holds.
	r = restored.runIn("take over\n", "push", "--take-over", "r1")
	if r.code != exitOK || !strings.Contains(r.out, "gateway r1: accepted") ||
		!strings.Contains(r.out, "Machines and names removed since a backup of this registry was taken would come back.") {
		t.Fatalf("take over: exit %d\n%s%s", r.code, r.out, r.err)
	}
	if got := f.portalsInRed(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("red holds %v after the take-over", got)
	}
	// From now on the restored registry pushes as usual: it names what red
	// took from it.
	f.clk.Advance(time.Minute)
	if r := restored.run("push"); r.code != exitOK {
		t.Fatalf("push after the take-over: exit %d\n%s%s", r.code, r.out, r.err)
	}
	// And the registry the backup was taken from is now the one that
	// disagrees with red.
	f.clk.Advance(time.Minute)
	if r := f.run("push"); r.code != exitPending || !explained(r.out) {
		t.Fatalf("push from the original: exit %d\n%s%s", r.code, r.out, r.err)
	}
}

// Proves SPEC §10: `push --take-over` and `push --reset-clock` cannot be combined.
func TestTakeOverUsage(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	for _, args := range [][]string{
		{"push", "--take-over", "--reset-clock"},
		{"push", "--take-over", "r1", "r2"},
	} {
		if r := f.runIn("take over\nreset\n", args...); r.code != exitUsage {
			t.Errorf("%v: exit %d", args, r.code)
		}
	}
	if r := f.runIn("take over\n", "push", "--take-over", "nosuch"); r.code == exitOK {
		t.Errorf("an unknown red: exit %d", r.code)
	}
	// Without a red named, every red is taken over.
	if r := f.runIn("take over\n", "push", "--take-over"); r.code != exitOK || !strings.Contains(r.out, "gateway r1: accepted") {
		t.Fatalf("take over all: exit %d\n%s%s", r.code, r.out, r.err)
	}
}

// loseAnswer delivers each push to red and then loses red's answer on the
// way back, as a connection that drops at the last moment would.
type loseAnswer struct{ inner Transport }

func (l loseAnswer) Push(ctx context.Context, d, expect string, file []byte) ([]byte, error) {
	if _, err := l.inner.Push(ctx, d, expect, file); err != nil {
		return nil, err
	}
	return nil, errors.New("the connection dropped")
}

func (l loseAnswer) Status(ctx context.Context, d string) ([]byte, error) {
	return l.inner.Status(ctx, d)
}

// Proves SPEC §10: if red holds a statement this registry signed (a push whose answer was lost on the way back), the admin sends the push again naming that one, once, and it is accepted with no confirmation.
func TestLostAnswerIsSentAgain(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("a")
	f.tr.inner = loseAnswer{f.red}
	f.clk.Advance(time.Minute)
	text, _ := f.pairString()
	if r := f.run("machine", "add", "b", "--gateway", "r1", "--pair", text); r.code != exitPending || !strings.Contains(r.out, "the gateway could not be reached") {
		t.Fatalf("the lost push: exit %d\n%s%s", r.code, r.out, r.err)
	}
	// Red took it: it holds b, though the admin does not know.
	if got := f.portalsInRed(); !slices.Equal(got, []string{"a", "b"}) {
		t.Fatalf("red holds %v", got)
	}
	f.tr.inner = f.red
	f.clk.Advance(time.Minute)
	before := f.red.pushes.Load()
	r := f.runIn("", "push")
	if r.code != exitOK || !strings.Contains(r.out, "gateway r1: accepted") || strings.Contains(r.out, "take-over") || strings.Contains(r.out, "held-differs") {
		t.Fatalf("push after the lost answer: exit %d\n%s%s", r.code, r.out, r.err)
	}
	if n := f.red.pushes.Load() - before; n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
	f.withReg(func(reg *registry.Registry) {
		p, err := reg.GetPush("r1")
		if err != nil || p.Outcome != registry.OutcomeAccepted || p.Statement.Hash != stmtHashOf(f.red.pushedBytes()) {
			t.Fatalf("recorded %v %+v", err, p)
		}
	})
	// And the next push names what red took, in one connection.
	f.clk.Advance(time.Minute)
	before = f.red.pushes.Load()
	if r := f.run("push"); r.code != exitOK || f.red.pushes.Load()-before != 1 {
		t.Fatalf("the next push: exit %d, %d connections", r.code, f.red.pushes.Load()-before)
	}
}

// Proves SPEC §10: if the admin sends again and red still says it holds another statement, the push is recorded refused and the operator is told; it is sent again only once.
func TestSentAgainOnlyOnce(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	signedBefore := stmtHashOf(f.red.pushedBytes())
	f.addBlue("a")
	// A red that always says it holds the statement of the first push, one
	// this registry signed but not the last it pushed there.
	calls := 0
	f.tr.inner = transportFunc(func(_ context.Context, _ string, file []byte) ([]byte, error) {
		calls++
		a := push.NewRefused(file, push.ReasonHeldDiffers, signedBefore)
		return a.Marshal()
	})
	f.clk.Advance(time.Minute)
	r := f.run("push")
	if r.code != exitPending || !explained(r.out) || calls != 2 ||
		!strings.Contains(r.out, "gateway r1: the public host holds a statement this registry signed, but not the one it last pushed there") {
		t.Fatalf("exit %d, %d calls\n%s%s", r.code, calls, r.out, r.err)
	}
}

// Proves SPEC §10: a fresh registry pointed at a red that already holds a file is refused and told about `--take-over`, which then works.
func TestFreshRegistryOnUsedRed(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("a")
	held := f.red.pushedBytes()
	// A new admin directory with the same signing key, and nothing else.
	fresh := f.sibling(filepath.Join(t.TempDir(), "fresh"))
	if err := os.MkdirAll(filepath.Join(fresh.dir, keysDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fresh.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(f.dir, keysDir, grantKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fresh.dir, keysDir, grantKeyFile), key, 0o600); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(time.Minute)
	r := fresh.run("gateway", "add", "r1", testDest, "--zone", testZone, "--prepared", f.red.pub.String())
	if r.code != exitPending || !explained(r.out) || !bytes.Equal(f.red.pushedBytes(), held) {
		t.Fatalf("gateway add on a used red: exit %d\n%s%s", r.code, r.out, r.err)
	}
	f.clk.Advance(time.Minute)
	r = fresh.runIn("take over\n", "push", "--take-over", "r1")
	if r.code != exitOK || len(f.portalsInRed()) != 0 {
		t.Fatalf("take over: exit %d, red holds %v\n%s%s", r.code, f.portalsInRed(), r.out, r.err)
	}
}

// Proves SPEC §10: a red that was set up again holds nothing; a push that names a statement there is refused, and the admin says the host holds none.
func TestRebuiltRedHoldsNone(t *testing.T) {
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("a")
	// The host was set up again by other means, and the registry was not
	// told: it holds none, and refuses a push that names a statement.
	calls := 0
	f.tr.inner = transportFunc(func(_ context.Context, _ string, file []byte) ([]byte, error) {
		calls++
		a := push.NewRefused(file, push.ReasonHeldDiffers, "")
		return a.Marshal()
	})
	f.clk.Advance(time.Minute)
	r := f.run("push")
	if r.code != exitPending || !explained(r.out) || calls != 1 ||
		!strings.Contains(r.out, "gateway r1: the public host holds no statement, where this registry expected the one it last pushed there") {
		t.Fatalf("push to a rebuilt red: exit %d, %d calls\n%s%s", r.code, calls, r.out, r.err)
	}
}
