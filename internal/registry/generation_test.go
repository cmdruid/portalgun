package registry

import (
	"database/sql"
	"errors"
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

func TestGenerationNeverRepeats(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	const nm = "a.example.test"
	add := func(mode grant.Mode, at int64) {
		t.Helper()
		if err := r.AddName(nm, "blue1", mode, 80, nil, at); err != nil {
			t.Fatal(err)
		}
	}
	// Proves SPEC §6: a link name removed, released from its hold-back and added again comes back with a generation it never had.
	add(grant.ModeLink, 10)
	if g := genOf(t, r, nm); g != 1 {
		t.Fatalf("first generation %d", g)
	}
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
	if g := genOf(t, r, nm); g != 2 {
		t.Fatalf("second generation %d", g)
	}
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
	if g := genOf(t, r, nm); g != 3 {
		t.Fatalf("third generation %d", g)
	}
	// Proves SPEC §6: removing the name's portal and pairing a new one does not reset the counter.
	if err := r.RemoveBlue("blue1", 19); err != nil {
		t.Fatal(err)
	}
	addBlue(t, r, "blue2", "red1")
	if err := r.AddName(nm, "blue2", grant.ModeLink, 80, nil, 20); err != nil {
		t.Fatal(err)
	}
	if g := genOf(t, r, nm); g != 4 {
		t.Fatalf("after portal removal %d", g)
	}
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
	if v := schemaVersionOf(t, d); v != "4" {
		t.Fatalf("version %s", v)
	}
	if g := genOf(t, r, "a.example.test"); g != 3 {
		t.Fatalf("kept generation %d", g)
	}
	if err := r.RemoveName("a.example.test", 200); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, nil, 201); err != nil {
		t.Fatal(err)
	}
	if g := genOf(t, r, "a.example.test"); g != 4 {
		t.Fatalf("re-added generation %d", g)
	}
	if err := r.RemoveName("o.example.test", 202); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("o.example.test", "blue1", grant.ModeLink, 80, nil, 203); err != nil {
		t.Fatal(err)
	}
	if g := genOf(t, r, "o.example.test"); g != 1 {
		t.Fatalf("open name's first link generation %d", g)
	}
}

func TestRaiseGeneration(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, nil, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("o.example.test", "blue1", grant.ModeOpen, 80, nil, 10); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6: raising a link name's generation gives a number above the highest it had, each time.
	for want := uint64(2); want <= 3; want++ {
		if g, err := r.RaiseGeneration("a.example.test", 11); err != nil || g != want || genOf(t, r, "a.example.test") != want {
			t.Fatalf("got %d %v, want %d", g, err, want)
		}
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
	if err := r.AddName("a.example.test", "blue1", grant.ModeLink, 80, nil, 13); err != nil {
		t.Fatal(err)
	}
	if g := genOf(t, r, "a.example.test"); g != 4 {
		t.Fatalf("got %d", g)
	}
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
