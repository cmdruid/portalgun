package registry

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/state"
)

var wAcct = grant.Account{Name: "svc", UID: 1001}

const wName = "*.apps.example.test"

// rndLabel is the i-th label of sixteen characters of the random alphabet.
func rndLabel(i int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyz234567"
	b := []byte(strings.Repeat("a", 16))
	for p := 15; i > 0 && p >= 0; p-- {
		b[p] = alpha[i%32]
		i /= 32
	}
	return string(b)
}

func rndNames(from, n int) []string {
	var out []string
	for i := from; i < from+n; i++ {
		out = append(out, rndLabel(i)+".apps.example.test")
	}
	return out
}

func wildReg(t *testing.T) *Registry {
	t.Helper()
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	return r
}

func TestAddWildcardRules(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	bad := func(want error, name, blue string, acct grant.Account) {
		t.Helper()
		if err := r.AddWildcard(name, blue, &acct, nil, 0, 0, 10); !errors.Is(err, want) {
			t.Fatalf("%q %q: got %v, want %v", name, blue, err, want)
		}
	}
	// Proves SPEC §8: a wildcard is one label directly under the zone, and the label is not reserved.
	bad(ErrInvalid, "apps.example.test", "blue1", wAcct)
	bad(ErrInvalid, "*.a.b.example.test", "blue1", wAcct)
	bad(ErrInvalid, "*.example.test", "blue1", wAcct)
	bad(ErrInvalid, "*.tunnel.example.test", "blue1", wAcct)
	bad(ErrInvalid, "*.apps.other.test", "blue1", wAcct)
	// Proves SPEC §8: a wildcard has an account, and the account follows §6's rules.
	bad(ErrInvalid, wName, "blue1", grant.Account{})
	bad(ErrInvalid, wName, "blue1", grant.Account{Name: "root", UID: 0})
	bad(ErrNotFound, wName, "nobody-here", wAcct)
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	w, err := r.GetName(wName)
	if err != nil || w.Kind != KindWildcard || w.State != StatePending || w.Account == nil || *w.Account != wAcct ||
		w.Dest.Kind != DestNone || w.Blue != "blue1" || w.BlockFirst != 0 {
		t.Fatalf("%+v %v", w, err)
	}
	// Proves SPEC §8: a machine holds at most one wildcard.
	bad(ErrExists, "*.more.example.test", "blue1", wAcct)
	// Proves SPEC §8: a wildcard is registered once, whichever machine asks.
	bad(ErrExists, wName, "blue2", wAcct)
	// Proves SPEC §8: a wildcard's label and a static name are never the same word, in either order.
	if err := r.AddName("shop.example.test", "blue2", grant.ModeOpen, 8080, nil, 10); err != nil {
		t.Fatal(err)
	}
	bad(ErrExists, "*.shop.example.test", "blue2", wAcct)
	if err := r.AddName("apps.example.test", "blue2", grant.ModeOpen, 8080, nil, 10); !errors.Is(err, ErrExists) {
		t.Fatalf("static name with a wildcard's label: %v", err)
	}
	if got, err := r.WildcardFor("x.apps.example.test"); err != nil || got.Name != wName {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := r.WildcardFor("x.shop.example.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if g, err := r.GetWildcard("blue1"); err != nil || g.Name != wName {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := r.GetWildcard("blue2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func TestCheckBlock(t *testing.T) {
	for _, row := range []struct {
		name        string
		first, last int
		ok          bool
	}{
		// Proves SPEC §8: a port block is within 1024 to 65535 of at most 1024 ports.
		{"smallest", 1024, 1024, true},
		{"largest allowed", 2000, 3023, true},
		{"one too many", 2000, 3024, false},
		{"below the bound", 1023, 2000, false},
		{"above the bound", 65000, 65536, false},
		{"upside down", 3000, 2000, false},
		{"zero", 0, 0, false},
		{"top of the range", 64512, 65535, true},
	} {
		if err := CheckBlock(row.first, row.last); (err == nil) != row.ok || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%s: %v", row.name, err)
		}
	}
}

func TestAddRandomRules(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcard(wName, "blue1", &wAcct, rndNames(1, 2), 5000, 5009, 10); err != nil {
		t.Fatal(err)
	}
	w, _ := r.GetName(wName)
	if w.BlockFirst != 5000 || w.BlockLast != 5009 {
		t.Fatalf("%+v", w)
	}
	all, _ := r.ListNames("blue1")
	if len(all) != 3 {
		t.Fatalf("%+v", all)
	}
	for _, n := range all[1:] {
		// Proves SPEC §8: a random name is open, has no port of its own and no account.
		if n.Kind != KindRandom || n.Mode != grant.ModeOpen || n.Port != 0 || n.Account != nil || n.State != StatePending {
			t.Fatalf("%+v", n)
		}
	}
	bad := func(why string, err error, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", why, err, want)
		}
	}
	// Proves SPEC §8: a later run adds names with the same block, or with none given.
	if err := r.AddRandom("blue1", rndNames(10, 2), 0, 0, 11); err != nil {
		t.Fatal(err)
	}
	if err := r.AddRandom("blue1", rndNames(20, 1), 5000, 5009, 11); err != nil {
		t.Fatal(err)
	}
	bad("another block", r.AddRandom("blue1", rndNames(30, 1), 5000, 5010, 11), ErrInvalid)
	// Proves SPEC §8: a name is one label of sixteen random characters under the wildcard, and is registered once.
	bad("short label", r.AddRandom("blue1", []string{"abc.apps.example.test"}, 0, 0, 11), ErrInvalid)
	bad("wrong place", r.AddRandom("blue1", []string{rndLabel(40) + ".other.example.test"}, 0, 0, 11), ErrInvalid)
	bad("twice in one call", r.AddRandom("blue1", append(rndNames(41, 1), rndNames(41, 1)...), 0, 0, 11), ErrInvalid)
	bad("registered", r.AddRandom("blue1", rndNames(1, 1), 0, 0, 11), ErrExists)
	bad("none", r.AddRandom("blue1", nil, 0, 0, 11), ErrInvalid)
	bad("no wildcard", func() error {
		addBlue(t, r, "blue2", "red1")
		return r.AddRandom("blue2", rndNames(50, 1), 5000, 5009, 11)
	}(), ErrInvalid)
	// Proves SPEC §8: a wildcard has at most 256 random names.
	if err := r.AddRandom("blue1", rndNames(100, 256-5), 0, 0, 12); err != nil {
		t.Fatal(err)
	}
	bad("257th", r.AddRandom("blue1", rndNames(400, 1), 0, 0, 12), ErrInvalid)
}

func TestFirstRandomNeedsABlock(t *testing.T) {
	r := wildReg(t)
	// Proves SPEC §8: the first random names come with a port block.
	if err := r.AddWildcard(wName, "blue1", &wAcct, rndNames(1, 1), 0, 0, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	// The refused call leaves nothing behind: all or nothing.
	if _, err := r.GetName(wName); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if err := r.AddWildcard(wName, "blue1", &wAcct, rndNames(1, 1), 3000, 2000, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
}

func TestPortBlockAndPorts(t *testing.T) {
	r := wildReg(t)
	if err := r.AddName("shop.example.test", "blue1", grant.ModeOpen, 5005, nil, 10); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §8: a block holds no port that another entry of the same machine leads to.
	if err := r.AddWildcard(wName, "blue1", &wAcct, rndNames(1, 1), 5000, 5009, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	if err := r.AddWildcard(wName, "blue1", &wAcct, rndNames(1, 1), 5010, 5019, 10); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §8: no later name of the machine may take a port inside the block.
	if err := r.AddName("two.example.test", "blue1", grant.ModeOpen, 5015, nil, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static: %v", err)
	}
	if err := r.AddFixed("x.apps.example.test", grant.ModeOpen, 5010, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("fixed: %v", err)
	}
	if err := r.AddName("two.example.test", "blue1", grant.ModeOpen, 5020, nil, 10); err != nil {
		t.Fatal(err)
	}
	// A block that has no random names left lets go of its ports.
	all, _ := r.ListNames("blue1")
	for _, n := range all {
		if n.Kind == KindRandom {
			if err := r.RemoveName(n.Name, 11); err != nil {
				t.Fatal(err)
			}
		}
	}
	if w, _ := r.GetName(wName); w.BlockFirst != 0 || w.BlockLast != 0 {
		t.Fatalf("%+v", w)
	}
	if err := r.AddName("three.example.test", "blue1", grant.ModeOpen, 5015, nil, 12); err != nil {
		t.Fatal(err)
	}
}

func TestAddFixedRules(t *testing.T) {
	r := wildReg(t)
	bad := func(name string, mode grant.Mode, port int, want error) {
		t.Helper()
		if err := r.AddFixed(name, mode, port, 10); !errors.Is(err, want) {
			t.Fatalf("%q %d: got %v, want %v", name, port, err, want)
		}
	}
	// Proves SPEC §8: a fixed name stands under a wildcard that is registered.
	bad("x.apps.example.test", grant.ModeOpen, 8080, ErrInvalid)
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixed("x.apps.example.test", grant.ModeLink, 8080, 10); err != nil {
		t.Fatal(err)
	}
	n, err := r.GetName("x.apps.example.test")
	// Proves SPEC §8: a fixed name has the wildcard's machine, no account of its own, a port and a mode, and is pending with its wildcard.
	if err != nil || n.Kind != KindFixed || n.Blue != "blue1" || n.Account != nil || n.Port != 8080 ||
		n.Dest != (Dest{Kind: DestPort, Value: "8080"}) || n.State != StatePending || n.Generation == 0 {
		t.Fatalf("%+v %v", n, err)
	}
	bad("x.apps.example.test", grant.ModeOpen, 8081, ErrExists)
	bad("a.b.apps.example.test", grant.ModeOpen, 8081, ErrInvalid)
	bad("Y.apps.example.test", grant.ModeOpen, 8081, ErrInvalid)
	bad("y.apps.example.test", "keys", 8081, ErrInvalid)
	bad("y.apps.example.test", grant.ModeOpen, 0, ErrInvalid)
	bad("y.other.example.test", grant.ModeOpen, 8081, ErrInvalid)
	// Proves SPEC §8: names with one owner may share a port; another owner's port is refused.
	if err := r.AddFixed("z.apps.example.test", grant.ModeLink, 8080, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddName("shop.example.test", "blue1", grant.ModeOpen, 9000, &grant.Account{Name: "other", UID: 1002}, 10); err != nil {
		t.Fatal(err)
	}
	bad("w.apps.example.test", grant.ModeOpen, 9000, ErrInvalid)
	if err := r.AddName("shop2.example.test", "blue1", grant.ModeOpen, 8080, &grant.Account{Name: "other", UID: 1002}, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static onto a fixed name's port: %v", err)
	}
	if err := r.AddName("shop3.example.test", "blue1", grant.ModeLink, 8080, &wAcct, 10); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §8: a fixed name cannot be activated alone.
	if err := r.ActivateName("x.apps.example.test", 11); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
}

func TestWildcardLifeAndHold(t *testing.T) {
	r := wildReg(t)
	b2p := addBlue(t, r, "blue2", "red1")
	_ = b2p
	if err := r.AddWildcard(wName, "blue1", &wAcct, rndNames(1, 2), 5000, 5009, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixed("x.apps.example.test", grant.ModeOpen, 8080, 10); err != nil {
		t.Fatal(err)
	}
	clearPending(t, r, "red1")
	// Proves SPEC §8: a fixed name is active when its wildcard is, and not before.
	if err := r.ActivateName(wName, 20); err != nil {
		t.Fatal(err)
	}
	act, err := r.ActiveNames("blue1")
	if err != nil || len(act) != 4 {
		t.Fatalf("%+v %v", act, err)
	}
	if !pending(t, r, "red1") {
		t.Fatal("not pending")
	}
	if h, err := r.History(wName); err != nil || len(h) != 1 || h[0].To != nil {
		t.Fatalf("%+v %v", h, err)
	}
	if h, _ := r.History("x.apps.example.test"); len(h) != 0 {
		t.Fatalf("a name under a wildcard has no history of its own: %+v", h)
	}
	clearPending(t, r, "red1")
	// A fixed or a random name added to an active wildcard is active at once.
	if err := r.AddFixed("y.apps.example.test", grant.ModeOpen, 8081, 21); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.GetName("y.apps.example.test"); n.State != StateActive {
		t.Fatalf("%+v", n)
	}
	if !pending(t, r, "red1") {
		t.Fatal("not pending")
	}
	clearPending(t, r, "red1")
	if err := r.AddRandom("blue1", rndNames(10, 1), 0, 0, 22); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.GetName(rndLabel(10) + ".apps.example.test"); n.State != StateActive {
		t.Fatalf("%+v", n)
	}
	// Removing a random or a fixed name removes only it.
	clearPending(t, r, "red1")
	if err := r.RemoveName(rndLabel(10)+".apps.example.test", 23); err != nil {
		t.Fatal(err)
	}
	if !pending(t, r, "red1") {
		t.Fatal("not pending")
	}
	if ok, _ := r.HeldBack(rndLabel(1) + ".apps.example.test"); ok {
		t.Fatal("a random name is not held back alone")
	}
	// Proves SPEC §8: removing a wildcard removes everything under it and holds the label back.
	if err := r.RemoveName(wName, 30); err != nil {
		t.Fatal(err)
	}
	if left, _ := r.ListNames("blue1"); len(left) != 0 {
		t.Fatalf("%+v", left)
	}
	if ok, err := r.HeldBack(wName); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	// Proves SPEC §8: a held wildcard can be added again only to the machine that held it.
	if err := r.AddWildcard(wName, "blue2", &wAcct, nil, 0, 0, 31); !errors.Is(err, ErrHeldBack) {
		t.Fatalf("%v", err)
	}
	if err := r.AddName("apps.example.test", "blue2", grant.ModeOpen, 80, nil, 31); !errors.Is(err, ErrHeldBack) {
		t.Fatalf("a static name of the held label: %v", err)
	}
	if held, err := r.HeldBackFor(wName, "blue1"); err != nil || held {
		t.Fatalf("%v %v", held, err)
	}
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 32); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(wName, 33); err != nil {
		t.Fatal(err)
	}
	if err := r.Release(wName, 34); err != nil {
		t.Fatal(err)
	}
	if err := r.AddWildcard(wName, "blue2", &wAcct, nil, 0, 0, 35); err != nil {
		t.Fatal(err)
	}
}

func TestPendingWildcardRemovalLeavesNoHold(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	if err := r.AddWildcard(wName, "blue1", &wAcct, rndNames(1, 1), 5000, 5009, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(wName, 11); err != nil {
		t.Fatal(err)
	}
	if ok, _ := r.HeldBack(wName); ok {
		t.Fatal("a wildcard that was only pending is not held back")
	}
	if err := r.AddWildcard(wName, "blue2", &wAcct, nil, 0, 0, 12); err != nil {
		t.Fatal(err)
	}
}

func TestMigrationFromVersion5KeepsNames(t *testing.T) {
	// Proves SPEC §7: a version-5 registry file opens at the current version, each name's port kept as a destination of kind port, and can then hold a wildcard.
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
		{migrateV2toV3, nil},
		{migrateV3toV4, nil},
		{migrateV4toV5, nil},
		{`INSERT INTO meta(key, value) VALUES('schema_version','5')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES('red1','example.test','root@red.example.test',?,'1',0)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats) VALUES('blue1','red1',?,?,?,?,'1')`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account}},
		{`INSERT INTO name(name, blue, kind, mode, port, account_name, account_uid, state, generation, added) VALUES('a.example.test','blue1','static','link',8080,'svc',1001,'active',3,100)`, nil},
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
	if v := schemaVersionOf(t, d); v != "10" {
		t.Fatalf("version %s", v)
	}
	n, err := r.GetName("a.example.test")
	if err != nil || n.Kind != KindStatic || n.Port != 8080 || n.Dest != (Dest{Kind: DestPort, Value: "8080"}) ||
		n.Generation != 3 || n.State != StateActive || n.Account == nil || n.Account.UID != 1001 || n.BlockFirst != 0 {
		t.Fatalf("%+v %v", n, err)
	}
	if err := r.AddWildcard(wName, "blue1", &wAcct, rndNames(1, 1), 5000, 5009, 200); err != nil {
		t.Fatal(err)
	}
}

func TestFixedNameCheck(t *testing.T) {
	// Proves SPEC §8: a fixed name's own values follow a name's rules.
	if err := CheckFixed("x.apps.example.test", grant.ModeLink, 80); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mode grant.Mode
		port int
	}{
		{"X.apps.example.test", grant.ModeOpen, 80},
		{"x.apps.example.test", "keys", 80},
		{"x.apps.example.test", grant.ModeOpen, 70000},
	} {
		if err := CheckFixed(c.name, c.mode, c.port); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if WildcardLabel("*.apps.example.test") != "apps" || WildcardLabel("apps.example.test") != "" {
		t.Fatal("label")
	}
}
