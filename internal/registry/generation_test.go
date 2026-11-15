package registry

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/state"
)

func genOf(t *testing.T, r *Registry, name string) uint64 {
	t.Helper()
	n, err := r.GetName(name)
	if err != nil {
		t.Fatal(err)
	}
	return n.Generation
}

// wantNewGeneration fails unless g is above every number in earlier and,
// when the time at is above them all too, equal to it.
func wantNewGeneration(t *testing.T, g uint64, earlier []uint64, at int64) {
	t.Helper()
	top := uint64(0)
	for _, e := range earlier {
		if g <= e {
			t.Fatalf("generation %d is not above the earlier %d", g, e)
		}
		top = max(top, e)
	}
	if uint64(at) > top && g != uint64(at) {
		t.Fatalf("generation %d, want the time %d", g, at)
	}
}

func TestGenerationNeverRepeats(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	const nm = "a.example.test"
	add := func(mode grant.Mode, at int64) {
		t.Helper()
		if err := r.AddName(nm, "blue1", mode, 80, &wAcct, at); err != nil {
			t.Fatal(err)
		}
	}
	var seen []uint64
	// Proves SPEC §6: a link name removed, released from its hold-back and added again comes back with a generation it never had.
	add(grant.ModeLink, 10)
	wantNewGeneration(t, genOf(t, r, nm), seen, 10)
	seen = append(seen, genOf(t, r, nm))
	if err := r.ActivateName(nm, 11); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(nm, 12); err != nil {
		t.Fatal(err)
	}
	if err := r.Release(nm, 13); err != nil {
		t.Fatal(err)
	}
	add(grant.ModeLink, 14)
	wantNewGeneration(t, genOf(t, r, nm), seen, 14)
	seen = append(seen, genOf(t, r, nm))
	// Proves SPEC §6: a name that was link, then open, then link again never repeats a generation, and an open name's generation stays 0.
	if err := r.RemoveName(nm, 15); err != nil { // pending only: no hold-back
		t.Fatal(err)
	}
	add(grant.ModeOpen, 16)
	if g := genOf(t, r, nm); g != 0 {
		t.Fatalf("open generation %d", g)
	}
	if err := r.RemoveName(nm, 17); err != nil {
		t.Fatal(err)
	}
	add(grant.ModeLink, 18)
	wantNewGeneration(t, genOf(t, r, nm), seen, 18)
	seen = append(seen, genOf(t, r, nm))
	// Proves SPEC §6: removing the name's portal and pairing a new one does not reset the counter.
	if err := r.RemoveBlue("blue1", 19); err != nil {
		t.Fatal(err)
	}
	addBlue(t, r, "blue2", "red1")
	if err := r.AddName(nm, "blue2", grant.ModeLink, 80, &wAcct, 20); err != nil {
		t.Fatal(err)
	}
	wantNewGeneration(t, genOf(t, r, nm), seen, 20)
}

func TestMigrationFromVersion2KeepsGenerations(t *testing.T) {
	// Proves SPEC §6: a version-2 registry file opens, its link names' generations seed the memory, and a name removed and added again goes above them.
	d, err := state.Open(filepath.Join(t.TempDir(), "admin"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(d.Path(), FileName)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	p := newPair(t)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{schemaV1, nil},
		{migrateV1toV2, nil},
		{`INSERT INTO meta(key, value) VALUES('schema_version','2')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES('red1','example.test','root@red.example.test',?,'1',0)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats) VALUES('blue1','red1',?,?,?,?,'1')`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account}},
		{`INSERT INTO name(name, blue, kind, mode, port, state, generation, added) VALUES('a.example.test','blue1','static','link',80,'pending',3,100)`, nil},
		{`INSERT INTO name(name, blue, kind, mode, port, state, generation, added) VALUES('o.example.test','blue1','static','open',80,'pending',0,100)`, nil},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	r, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if v := schemaVersionOf(t, d); v != "8" {
		t.Fatalf("version %s", v)
	}
	if g := genOf(t, r, "a.example.test"); g != 3 {
		t.Fatalf("kept generation %d", g)
	}
	if err := r.RemoveName("a.example.test", 200); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 81, &wAcct, 201); err != nil {
		t.Fatal(err)
	}
	wantNewGeneration(t, genOf(t, r, "a.example.test"), []uint64{3}, 201)
	if err := r.RemoveName("o.example.test", 202); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("o.example.test", "blue1", grant.ModeLink, 81, &wAcct, 203); err != nil {
		t.Fatal(err)
	}
	wantNewGeneration(t, genOf(t, r, "o.example.test"), nil, 203)
}

func TestRaiseGeneration(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, &wAcct, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("o.example.test", "blue1", grant.ModeOpen, 81, nil, 10); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6: raising a link name's generation gives a number above the highest it had, each time.
	seen := []uint64{genOf(t, r, "a.example.test")}
	for i := 0; i < 2; i++ {
		g, err := r.RaiseGeneration("a.example.test", 11)
		if err != nil || genOf(t, r, "a.example.test") != g {
			t.Fatalf("got %d %v", g, err)
		}
		wantNewGeneration(t, g, seen, 11)
		seen = append(seen, g)
	}
	// Proves SPEC §6: an open name has no links to end, and an unknown name is not found.
	if _, err := r.RaiseGeneration("o.example.test", 11); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := r.RaiseGeneration("no.example.test", 11); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// Proves SPEC §6: a name removed and added again goes above a raised generation.
	if err := r.RemoveName("a.example.test", 12); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, &wAcct, 13); err != nil {
		t.Fatal(err)
	}
	wantNewGeneration(t, genOf(t, r, "a.example.test"), seen, 13)
	// Proves SPEC §6: raising an active name's generation makes its red portal pending.
	if err := r.ActivateName("a.example.test", 14); err != nil {
		t.Fatal(err)
	}
	clearPending(t, r, "red1")
	if _, err := r.RaiseGeneration("a.example.test", 15); err != nil {
		t.Fatal(err)
	}
	if !pending(t, r, "red1") {
		t.Fatal("not pending")
	}
}

func TestNextGeneration(t *testing.T) {
	for _, row := range []struct {
		highest, current uint64
		at               int64
		want             uint64
	}{
		// Proves SPEC §6: a name never seen gets the time.
		{0, 0, 1_800_000_000, 1_800_000_000},
		// Proves SPEC §6: the time wins when it is above the highest remembered.
		{1_799_999_999, 1_799_999_999, 1_800_000_000, 1_800_000_000},
		// Proves SPEC §6: a second change in the same second goes one above the highest remembered.
		{1_800_000_000, 1_800_000_000, 1_800_000_000, 1_800_000_001},
		// Proves SPEC §6: a name's own generation above the memory still counts.
		{5, 1_800_000_007, 1_800_000_000, 1_800_000_008},
		// Proves SPEC §6: the memory above the name's own generation still counts.
		{1_800_000_009, 3, 1_800_000_000, 1_800_000_010},
	} {
		if got := nextGeneration(row.highest, row.current, row.at); got != row.want {
			t.Errorf("%+v: got %d", row, got)
		}
	}
}

// Proves SPEC §6: a link name's generation is the time of the change in seconds since 1970 when that is above every number the name had, so a name never link before starts at the time and not at 1.
func TestGenerationIsTheTime(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	const at = 1_800_000_000
	if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, &wAcct, at); err != nil {
		t.Fatal(err)
	}
	if g := genOf(t, r, "a.example.test"); g != at {
		t.Fatalf("generation %d, want %d", g, at)
	}
	if g, err := r.RaiseGeneration("a.example.test", at+60); err != nil || g != at+60 {
		t.Fatalf("raised to %d %v, want %d", g, err, at+60)
	}
}

// Proves SPEC §6: two raises of a link name's generation in the same second still give two different numbers, each above the one before.
func TestGenerationTwoRaisesInOneSecond(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	const at = 1_800_000_000
	if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, &wAcct, at); err != nil {
		t.Fatal(err)
	}
	seen := []uint64{genOf(t, r, "a.example.test")}
	for i := 0; i < 3; i++ {
		g, err := r.RaiseGeneration("a.example.test", at)
		if err != nil {
			t.Fatal(err)
		}
		wantNewGeneration(t, g, seen, at)
		seen = append(seen, g)
	}
}

// copyRegistry copies the registry file of the state directory at from to
// the one at to, as a backup and its restoration do.
func copyRegistry(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(from, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(to, FileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6: a registry restored from a copy taken before a raise never gives the name a number it gave before the restore, neither by raising it again nor by removing and adding it again, while the clock has not gone back.
func TestGenerationAfterRestore(t *testing.T) {
	const at = 1_800_000_000
	for _, how := range []string{"raise", "remove and add"} {
		t.Run(how, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "admin")
			backup := filepath.Join(t.TempDir(), "backup")
			r, _ := openDir(t, path)
			addRed(t, r, "red1", "example.test")
			addBlue(t, r, "blue1", "red1")
			if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, &wAcct, at); err != nil {
				t.Fatal(err)
			}
			first := genOf(t, r, "a.example.test")
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			copyRegistry(t, path, backup)
			r, _ = openDir(t, path)
			raised, err := r.RaiseGeneration("a.example.test", at+3600)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			copyRegistry(t, backup, path)
			r, _ = openDir(t, path)
			var again uint64
			if how == "raise" {
				if again, err = r.RaiseGeneration("a.example.test", at+7200); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := r.RemoveName("a.example.test", at+7200); err != nil {
					t.Fatal(err)
				}
				if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, &wAcct, at+7201); err != nil {
					t.Fatal(err)
				}
				again = genOf(t, r, "a.example.test")
			}
			if again <= raised || again <= first {
				t.Fatalf("after the restore %d; before it %d and %d", again, first, raised)
			}
		})
	}
}
