package registry

import (
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/state"
)

var (
	otherAcct = grant.Account{Name: "other", UID: 1002}
	kRoute9   = &grant.Route{Path: "/", Methods: []string{"GET"}, MaxBody: 100}
)

func fixedDoorOpts(port int, mode grant.Mode, a *grant.Account) NameOptions {
	o := NameOptions{Mode: mode, Port: port, Door: true, Account: a}
	if mode.HasKey() {
		o.Route = kRoute9
	}
	return o
}

// Proves SPEC §6 ("Proposed for phase M"): a registry of schema version 8 opens at version 9, an unlisted portal with no account takes its machine's wildcard's account, nothing else changes, and opening again changes nothing.
func TestMigrationFromVersion8GivesUnlistedPortalsAnAccount(t *testing.T) {
	d, err := state.Open(filepath.Join(t.TempDir(), "admin"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(d.Path(), FileName)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	p := newPair(t)
	door := randomLabel(t, names.DoorNameLen) + ".apps.example.test"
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
		{migrateV7toV8, nil},
		{`INSERT INTO meta(key, value) VALUES('schema_version','8')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES('red1','example.test','root@red.example.test',?,'1',0)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats, wildcard_authority, wildcard_account) VALUES('blue1','red1',?,?,?,?,'1',?,?)`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account, wcAuthority, wcAccount}},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added) VALUES('*.apps.example.test','blue1','wildcard','open','none','','svc',991,'active',0,100)`, nil},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, state, generation, added, route_path, route_methods, route_max_body, key_max_ttl, door, key_generation) VALUES(?,'blue1','fixed','key','socket','app','active',0,101,'/api','GET,POST',4096,3600,1,7)`, []any{door}},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added) VALUES('a.example.test','blue1','static','link','port','8080','svc',991,'active',3,102)`, nil},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, state, generation, added) VALUES('www.apps.example.test','blue1','fixed','open','port','8081','active',0,103)`, nil},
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
	if v := schemaVersionOf(t, d); v != "10" {
		t.Fatalf("version %s", v)
	}
	got, err := r.ListNames("blue1")
	if err != nil || len(got) != 4 {
		t.Fatalf("%+v %v", got, err)
	}
	svc := &grant.Account{Name: "svc", UID: 991}
	seen := map[string]Name{}
	for _, n := range got {
		seen[n.Name] = n
	}
	u := seen[door]
	if !u.Door || u.Kind != KindFixed || u.Account == nil || *u.Account != *svc || u.Mode != grant.ModeKey ||
		u.Dest != (Dest{Kind: DestSocket, Value: "app"}) || u.Route == nil || u.Route.Path != "/api" || u.KeyGeneration != 7 || u.KeyMaxTTL != 3600 || u.State != StateActive {
		t.Fatalf("unlisted: %+v", u)
	}
	if w := seen["*.apps.example.test"]; w.Account == nil || *w.Account != *svc {
		t.Fatalf("wildcard: %+v", w)
	}
	if a := seen["a.example.test"]; a.Account == nil || *a.Account != *svc || a.Generation != 3 {
		t.Fatalf("static: %+v", a)
	}
	if c := seen["www.apps.example.test"]; c.Account != nil || c.Door || c.Dest.Value != "8081" {
		t.Fatalf("chosen: %+v", c)
	}
	if b, err := r.GetBlue("blue1"); err != nil || b.WildcardAccount != wcAccount {
		t.Fatalf("%+v %v", b, err)
	}
	_ = r.Close()
	r2, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	again, err := r2.ListNames("blue1")
	if err != nil || !reflect.DeepEqual(got, again) || schemaVersionOf(t, d) != "10" {
		t.Fatalf("second open changed rows: %v", err)
	}
}

func TestCheckOptionsUnlistedAccount(t *testing.T) {
	a := &otherAcct
	for _, c := range []struct {
		proof string
		o     NameOptions
		want  string // "" accepted, else the refusal text
	}{
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal has an account of its own.
		{"unlisted without account", NameOptions{Mode: grant.ModeLink, Port: 80, Door: true}, "an unlisted portal has an account of its own"},
		{"unlisted with account", NameOptions{Mode: grant.ModeLink, Port: 80, Door: true, Account: a}, ""},
		// Proves SPEC §6 ("Proposed for phase M"): a chosen fixed name never has an account of its own.
		{"chosen with account", NameOptions{Mode: grant.ModeLink, Port: 80, Account: a}, "a fixed name takes its wildcard's account and has none of its own"},
		{"chosen without account", NameOptions{Mode: grant.ModeLink, Port: 80}, ""},
		// Proves SPEC §6 ("Proposed for phase M"): the account of an unlisted portal is a valid account.
		{"unlisted with root", NameOptions{Mode: grant.ModeLink, Port: 80, Door: true, Account: &grant.Account{Name: "root", UID: 0}}, "a name's account is a valid account name, not root or nobody, with a uid that is not 0 or 65534"},
	} {
		err := CheckOptions(KindFixed, c.o)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.proof, err)
		case c.want != "" && (!errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v", c.proof, err)
		}
	}
}

func TestAddWildcardWithoutAccount(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	if err := r.SetWildcardAccount("blue2", wcAuthority, wcAccount); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a wildcard has no account only when its machine has an issuer account.
	if err := r.AddWildcard(wName, "blue1", nil, nil, 0, 0, 10); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no issuer account: %v", err)
	}
	if err := r.AddWildcard("*.other.example.test", "blue2", nil, nil, 0, 0, 10); err != nil {
		t.Fatalf("issuer account: %v", err)
	}
	w, err := r.GetWildcard("blue2")
	if err != nil || w.Account != nil {
		t.Fatalf("%+v %v", w, err)
	}
	door := randomLabel(t, names.DoorNameLen) + ".other.example.test"
	if err := r.AddFixedWith(door, fixedDoorOpts(7000, grant.ModeLink, &otherAcct), 11); err != nil {
		t.Fatal(err)
	}
	if n, err := r.GetName(door); err != nil || n.Account == nil || *n.Account != otherAcct {
		t.Fatalf("%+v %v", n, err)
	}
}

func TestAddFixedWithAccountRules(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	door := func() string { return randomLabel(t, names.DoorNameLen) + ".apps.example.test" }
	// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal has an account of its own.
	if err := r.AddFixedWith(door(), fixedDoorOpts(7000, grant.ModeLink, nil), 11); !errors.Is(err, ErrInvalid) {
		t.Fatalf("door without account: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a chosen fixed name never has an account of its own.
	if err := r.AddFixedWith("www.apps.example.test", NameOptions{Mode: grant.ModeLink, Port: 7001, Account: &otherAcct}, 11); !errors.Is(err, ErrInvalid) {
		t.Fatalf("chosen with account: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): reading rows back shows an unlisted portal's own account, and a chosen name has none.
	d := door()
	if err := r.AddFixedWith(d, fixedDoorOpts(7002, grant.ModeKey, &otherAcct), 12); err != nil {
		t.Fatal(err)
	}
	if err := r.AddFixedWith("www.apps.example.test", NameOptions{Mode: grant.ModeLink, Port: 7003}, 12); err != nil {
		t.Fatal(err)
	}
	all, err := r.ListNames("blue1")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range all {
		switch n.Name {
		case d:
			if n.Account == nil || *n.Account != otherAcct || !n.Door {
				t.Errorf("unlisted: %+v", n)
			}
		case "www.apps.example.test":
			if n.Account != nil {
				t.Errorf("chosen: %+v", n)
			}
		}
	}
}

func TestSharedDestinationUsesOwnAccount(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	door := func() string { return randomLabel(t, names.DoorNameLen) + ".apps.example.test" }
	// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal for account B under a wildcard of account A is accepted.
	if err := r.AddFixedWith(door(), fixedDoorOpts(7100, grant.ModeLink, &otherAcct), 11); err != nil {
		t.Fatalf("B under A's wildcard: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): two accounts cannot hold unlisted portals on one destination.
	if err := r.AddFixedWith(door(), fixedDoorOpts(7100, grant.ModeLink, &wAcct), 12); !errors.Is(err, ErrInvalid) {
		t.Fatalf("A on B's destination: %v", err)
	}
	if err := r.AddFixedWith(door(), fixedDoorOpts(7100, grant.ModeLink, &grant.Account{Name: "third", UID: 1003}), 12); !errors.Is(err, ErrInvalid) {
		t.Fatalf("third on B's destination: %v", err)
	}
	if err := r.AddFixedWith(door(), fixedDoorOpts(7100, grant.ModeLink, &otherAcct), 13); err != nil {
		t.Fatalf("B again: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a chosen name, owned by the wildcard's account, cannot share a destination with another account's unlisted portal.
	if err := r.AddFixedWith("www.apps.example.test", NameOptions{Mode: grant.ModeLink, Port: 7100}, 14); !errors.Is(err, ErrInvalid) {
		t.Fatalf("chosen on B's destination: %v", err)
	}
	if err := r.AddName("s.example.test", "blue1", grant.ModeLink, 7100, &wAcct, 15); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static on B's destination: %v", err)
	}
}
