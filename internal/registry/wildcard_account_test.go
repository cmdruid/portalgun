package registry

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/state"
)

const (
	wcAuthority = "ca2.example.test"
	wcAccount   = "https://ca2.example.test/acct/1"
	wcAccount2  = "https://ca2.example.test/acct/2"
)

func randomLabel(t *testing.T, n int) string {
	t.Helper()
	l, err := names.RandomLabel(rand.Reader, n)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// Proves SPEC §6 ("The consumer's certificate"): a registry of schema version 7 opens at version 8 with every blue kept and no wildcard authority or account.
func TestMigrationFromVersion7HasNoWildcardAccount(t *testing.T) {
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
		{migrateV5toV6, nil},
		{migrateV6toV7, nil},
		{`INSERT INTO meta(key, value) VALUES('schema_version','7')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES('red1','example.test','root@red.example.test',?,'1',0)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats) VALUES('blue1','red1',?,?,?,?,'1')`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account}},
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
	b, err := r.GetBlue("blue1")
	if err != nil || b.Pair.Account != p.Account || b.WildcardAuthority != "" || b.WildcardAccount != "" || b.OwnAuthority() || b.WildcardPair().Account != b.Pair.Account {
		t.Fatalf("%+v %v", b, err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the wildcard's account is set for a machine that exists, with an authority of two labels and an account address, is never an account another machine or the machine itself has, is a no-op when repeated, and replaces the one set when no wildcard is held.
func TestSetWildcardAccount(t *testing.T) {
	r := wildReg(t)
	b2 := addBlue(t, r, "blue2", "red1")
	b1, _ := r.GetBlue("blue1")
	for _, c := range []struct {
		proof, blue, authority, account string
		want                            error
	}{
		{"a machine that is not registered", "nope", wcAuthority, wcAccount, ErrNotFound},
		{"an authority of one label", "blue1", "localhost", wcAccount, ErrInvalid},
		{"an account that is not an address", "blue1", wcAuthority, "acct 1", ErrInvalid},
		{"the machine's own first account", "blue1", wcAuthority, b1.Pair.Account, ErrExists},
		{"another machine's first account", "blue1", wcAuthority, b2.Account, ErrExists},
	} {
		if err := r.SetWildcardAccount(c.blue, c.authority, c.account); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.proof, err)
		}
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatal(err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatalf("again: %v", err)
	}
	if err := r.SetWildcardAccount("blue2", wcAuthority, wcAccount); !errors.Is(err, ErrExists) {
		t.Fatalf("another machine's wildcard account: %v", err)
	}
	// A machine cannot be paired with an account that is a wildcard's.
	p := newPair(t)
	p.Account = wcAccount
	if err := r.AddBlueAt("blue3", "red1", p, 1); !errors.Is(err, ErrExists) {
		t.Fatalf("pair: %v", err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount2); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if b, _ := r.GetBlue("blue1"); b.WildcardAccount != wcAccount2 || !b.OwnAuthority() || b.WildcardPair().Account != wcAccount2 || b.WildcardPair().Authority != wcAuthority || b.Pair.Account != b1.Pair.Account {
		t.Fatalf("%+v", b)
	}
	// While a wildcard is held: the same values are a no-op, others refused, and removing the wildcard frees it.
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount2); err != nil {
		t.Fatalf("same, held: %v", err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); !errors.Is(err, ErrInvalid) {
		t.Fatalf("held: %v", err)
	}
	if err := r.RemoveName(wName, 20); err != nil {
		t.Fatal(err)
	}
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatalf("after removal: %v", err)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the rules for names under a wildcard with an authority of its own are pure: no random names and no port block, and a fixed name must be a door.
func TestCheckOwnAuthorityRules(t *testing.T) {
	for _, c := range []struct {
		proof         string
		random, f, l  int
		wantRandomErr bool
	}{
		{"no random names and no block is allowed", 0, 0, 0, false},
		{"one random name is refused", 1, 0, 0, true},
		{"a port block is refused", 0, 5000, 5009, true},
	} {
		if err := CheckOwnAuthorityRandom(c.random, c.f, c.l); (err != nil) != c.wantRandomErr || (err != nil && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%s: %v", c.proof, err)
		}
	}
	if err := CheckOwnAuthorityFixed(true); err != nil {
		t.Errorf("a door: %v", err)
	}
	if err := CheckOwnAuthorityFixed(false); !errors.Is(err, ErrInvalid) {
		t.Errorf("a fixed name that is no door: %v", err)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): the registry enforces them where names are added, and a machine with no wildcard account is not bound by them.
func TestOwnAuthorityWildcardNames(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	if err := r.SetWildcardAccount("blue1", wcAuthority, wcAccount); err != nil {
		t.Fatal(err)
	}
	rnd := randomLabel(t, names.RandomNameLen) + ".apps.example.test"
	if err := r.AddWildcard(wName, "blue1", &wAcct, []string{rnd}, 5000, 5009, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("random at creation: %v", err)
	}
	if _, err := r.GetName(wName); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a refused wildcard was saved: %v", err)
	}
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddRandom("blue1", []string{rnd}, 5000, 5009, 11); !errors.Is(err, ErrInvalid) {
		t.Fatalf("random later: %v", err)
	}
	if err := r.AddFixed("www.apps.example.test", grant.ModeOpen, 8080, 12); !errors.Is(err, ErrInvalid) {
		t.Fatalf("typed fixed: %v", err)
	}
	door := randomLabel(t, names.DoorNameLen) + ".apps.example.test"
	if err := r.AddFixedWith(door, NameOptions{Mode: grant.ModeOpen, Port: 8081, Door: true, Account: &wAcct}, 13); err != nil {
		t.Fatalf("door: %v", err)
	}
	// Activation records the wildcard's account in the history, a static name's the first.
	if err := r.AddName("shop.example.test", "blue1", grant.ModeOpen, 9000, nil, 14); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{wName, "shop.example.test"} {
		if err := r.ActivateName(n, 20); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := r.GetBlue("blue1")
	for n, want := range map[string]string{wName: wcAccount, "shop.example.test": b.Pair.Account} {
		if h, err := r.History(n); err != nil || len(h) != 1 || h[0].Account != want {
			t.Fatalf("%s: %+v %v", n, h, err)
		}
	}
	// A machine without a wildcard account takes random and typed fixed names as before.
	if err := r.AddWildcard("*.other.example.test", "blue2", &wAcct, []string{randomLabel(t, names.RandomNameLen) + ".other.example.test"}, 6000, 6009, 10); err != nil {
		t.Fatalf("no wildcard account: %v", err)
	}
	if err := r.AddFixed("www.other.example.test", grant.ModeOpen, 8080, 12); err != nil {
		t.Fatalf("no wildcard account, fixed: %v", err)
	}
}
