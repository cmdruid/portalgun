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

var kRoute = &grant.Route{Path: "/api/", Methods: []string{"POST", "GET"}, MaxBody: 1024}

// appSock is the path of a socket the tests' names lead to.
const appSock = "/run/app/app.sock"

func TestCheckOptions(t *testing.T) {
	other := &grant.Account{Name: "svc", UID: 1001}
	rows := []struct {
		proof string
		kind  Kind
		o     NameOptions
		ok    bool
	}{
		// Proves SPEC §6 ("Proposed for phase K") K-2: the four modes are accepted.
		{"open", KindStatic, NameOptions{Mode: grant.ModeOpen, Port: 80}, true},
		{"link", KindStatic, NameOptions{Mode: grant.ModeLink, Port: 80, Account: other}, true},
		{"key", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Account: other, Route: kRoute}, true},
		{"link,key", KindStatic, NameOptions{Mode: grant.ModeLinkKey, Port: 80, Account: other, Route: kRoute, KeyMaxTTL: 3600}, true},
		// Proves SPEC §6 ("Proposed for phase K") K-2: no other mode is accepted.
		{"mode", KindStatic, NameOptions{Mode: "key,link", Port: 80}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-4: exactly one of a port and a socket.
		{"socket", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: appSock}, true},
		{"both", KindStatic, NameOptions{Mode: grant.ModeOpen, Port: 80, Socket: appSock}, false},
		{"neither", KindStatic, NameOptions{Mode: grant.ModeOpen}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket is a plain absolute path, not a relative one.
		{"socket relative", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: "a/b"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket is a path, not a name.
		{"socket name", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: "app"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path has no ".." component.
		{"socket dot dot", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: "/run/../app.sock"}, false},
		// Proves SPEC §6 ("Proposed for phase N"): a socket's path has no trailing "/".
		{"socket trailing slash", KindStatic, NameOptions{Mode: grant.ModeOpen, Socket: "/run/app/"}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-14: a static name that is not open has an account.
		{"link without account", KindStatic, NameOptions{Mode: grant.ModeLink, Port: 80}, false},
		{"key without account", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Route: kRoute}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-15: a fixed name takes its wildcard's account, never its own.
		{"fixed with account", KindFixed, NameOptions{Mode: grant.ModeOpen, Port: 80, Account: other}, false},
		{"fixed link", KindFixed, NameOptions{Mode: grant.ModeLink, Port: 80}, true},
		// Proves SPEC §6 ("Proposed for phase K") K-11: a route exactly when the mode has key.
		{"key without route", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Account: other}, false},
		{"link with route", KindStatic, NameOptions{Mode: grant.ModeLink, Port: 80, Account: other, Route: kRoute}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-12, K-13: a route's path, methods and body are bounded.
		{"route path", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Account: other, Route: &grant.Route{Path: "api", Methods: []string{"GET"}}}, false},
		{"route no methods", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Account: other, Route: &grant.Route{Path: "/", MaxBody: 1}}, false},
		{"route method", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Account: other, Route: &grant.Route{Path: "/", Methods: []string{"TRACE"}}}, false},
		{"route repeat", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Account: other, Route: &grant.Route{Path: "/", Methods: []string{"GET", "GET"}}}, false},
		{"route body", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Account: other, Route: &grant.Route{Path: "/", Methods: []string{"GET"}, MaxBody: grant.MaxRouteBody + 1}}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-10: a key's longest life only with key, up to ten years.
		{"ttl without key", KindStatic, NameOptions{Mode: grant.ModeLink, Port: 80, Account: other, KeyMaxTTL: 5}, false},
		{"ttl too long", KindStatic, NameOptions{Mode: grant.ModeKey, Port: 80, Account: other, Route: kRoute, KeyMaxTTL: grant.MaxKeyTTL + 1}, false},
		// Proves SPEC §6 ("Proposed for phase K") K-54: a door is a fixed name.
		{"door static", KindStatic, NameOptions{Mode: grant.ModeOpen, Port: 80, Door: true}, false},
		{"door fixed", KindFixed, NameOptions{Mode: grant.ModeOpen, Port: 80, Door: true, Account: other}, true},
	}
	for _, row := range rows {
		t.Run(row.proof, func(t *testing.T) {
			err := CheckOptions(row.kind, row.o)
			if row.ok != (err == nil) || err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestCheckSharedDest(t *testing.T) {
	a := &grant.Account{Name: "svc", UID: 1001}
	b := &grant.Account{Name: "svc2", UID: 1002}
	rows := []struct {
		proof string
		ka    Kind
		ma    grant.Mode
		aa    *grant.Account
		kb    Kind
		mb    grant.Mode
		ab    *grant.Account
		ok    bool
	}{
		// Proves SPEC §6 ("Proposed for phase K") K-17: two names with different accounts may not lead to one destination.
		{"same account", KindStatic, grant.ModeLink, a, KindStatic, grant.ModeLink, a, true},
		{"different accounts", KindStatic, grant.ModeLink, a, KindStatic, grant.ModeLink, b, false},
		{"fixed and static", KindFixed, grant.ModeLink, a, KindStatic, grant.ModeLink, b, false},
		// Proves SPEC §8: two static names are free to share a destination when either has no account.
		{"static open no account", KindStatic, grant.ModeOpen, nil, KindStatic, grant.ModeOpen, a, true},
		// Proves SPEC §6 ("Proposed for phase K") K-16: an open name and a protected name never share a destination.
		{"open and protected", KindStatic, grant.ModeOpen, a, KindStatic, grant.ModeKey, a, false},
		{"protected and open", KindFixed, grant.ModeLink, a, KindFixed, grant.ModeOpen, a, false},
		{"link and key", KindFixed, grant.ModeLink, a, KindFixed, grant.ModeKey, a, true},
	}
	for _, row := range rows {
		t.Run(row.proof, func(t *testing.T) {
			err := CheckSharedDest(row.ka, row.ma, row.aa, row.kb, row.mb, row.ab)
			if row.ok != (err == nil) || err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestAddKeyName(t *testing.T) {
	r := wildReg(t)
	// Proves SPEC §6 ("Proposed for phase K") K-9, K-11: a key name has a key generation, its route with the methods ascending, its longest life and its socket.
	o := NameOptions{Mode: grant.ModeKey, Socket: appSock, Account: &wAcct, Route: kRoute, KeyMaxTTL: 7200}
	if err := r.AddNameWith("k.example.test", "blue1", o, 100); err != nil {
		t.Fatal(err)
	}
	n, err := r.GetName("k.example.test")
	if err != nil || n.Dest != (Dest{Kind: DestSocket, Value: appSock}) || n.Socket != appSock || n.Port != 0 ||
		n.Generation != 0 || n.KeyGeneration != 100 || n.KeyMaxTTL != 7200 || n.Door ||
		n.Route == nil || n.Route.Path != "/api/" || strings.Join(n.Route.Methods, ",") != "GET,POST" || n.Route.MaxBody != 1024 {
		t.Fatalf("%+v %v", n, err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-9: link,key has both generations.
	o2 := NameOptions{Mode: grant.ModeLinkKey, Port: 9001, Account: &wAcct, Route: kRoute}
	if err := r.AddNameWith("lk.example.test", "blue1", o2, 101); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.GetName("lk.example.test"); n.Generation != 101 || n.KeyGeneration != 101 {
		t.Fatalf("%+v", n)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-22: raising one generation leaves the other alone, and each needs its way in.
	kg, err := r.RaiseKeyGeneration("lk.example.test", 150)
	if err != nil || kg != 150 {
		t.Fatalf("%d %v", kg, err)
	}
	if n, _ := r.GetName("lk.example.test"); n.Generation != 101 || n.KeyGeneration != 150 {
		t.Fatalf("%+v", n)
	}
	lg, err := r.RaiseGeneration("lk.example.test", 160)
	if err != nil || lg != 160 {
		t.Fatalf("%d %v", lg, err)
	}
	if n, _ := r.GetName("lk.example.test"); n.Generation != 160 || n.KeyGeneration != 150 {
		t.Fatalf("%+v", n)
	}
	if _, err := r.RaiseGeneration("k.example.test", 170); !errors.Is(err, ErrInvalid) {
		t.Fatalf("link generation of a key name: %v", err)
	}
	if err := r.AddName("l.example.test", "blue1", grant.ModeLink, 9002, &wAcct, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RaiseKeyGeneration("l.example.test", 170); !errors.Is(err, ErrInvalid) {
		t.Fatalf("key generation of a link name: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-9: a key generation is never used twice, not after the name is removed and added again.
	if err := r.RemoveName("lk.example.test", 200); err != nil {
		t.Fatal(err)
	}
	if err := r.AddNameWith("lk.example.test", "blue1", o2, 120); err != nil {
		t.Fatal(err)
	}
	if n, _ := r.GetName("lk.example.test"); n.KeyGeneration != 151 || n.Generation != 161 {
		t.Fatalf("%+v", n)
	}
}

func TestAddKeyNameRefusals(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcard(wName, "blue1", &wAcct, 10); err != nil {
		t.Fatal(err)
	}
	other := &grant.Account{Name: "other", UID: 1002}
	add := func(name string, o NameOptions) error { return r.AddNameWith(name+".example.test", "blue1", o, 20) }
	fix := func(name string, o NameOptions) error { return r.AddFixedWith(name+".apps.example.test", o, 20) }
	if err := add("a", NameOptions{Mode: grant.ModeKey, Socket: appSock, Account: &wAcct, Route: kRoute}); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-17: another account on the same socket, or the same port, is refused.
	if err := add("b", NameOptions{Mode: grant.ModeKey, Socket: appSock, Account: other, Route: kRoute}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("socket: %v", err)
	}
	if err := add("p", NameOptions{Mode: grant.ModeLink, Port: 9000, Account: &wAcct}); err != nil {
		t.Fatal(err)
	}
	if err := add("q", NameOptions{Mode: grant.ModeLink, Port: 9000, Account: other}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("port: %v", err)
	}
	// A socket and a port are different destinations.
	if err := add("c", NameOptions{Mode: grant.ModeKey, Port: 9000, Account: &wAcct, Route: kRoute}); err != nil {
		t.Fatalf("same account, link and key: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-16: an open name may not lead to a protected name's destination, whichever came first.
	if err := add("d", NameOptions{Mode: grant.ModeOpen, Socket: appSock}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static open on protected: %v", err)
	}
	if err := fix("d", NameOptions{Mode: grant.ModeOpen, Socket: appSock}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("fixed open on protected: %v", err)
	}
	if err := add("o", NameOptions{Mode: grant.ModeOpen, Port: 9100}); err != nil {
		t.Fatal(err)
	}
	if err := add("e", NameOptions{Mode: grant.ModeLink, Port: 9100, Account: &wAcct}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("static protected on open: %v", err)
	}
	if err := fix("e", NameOptions{Mode: grant.ModeLink, Port: 9100}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("fixed protected on open: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase K") K-54: a door is a fixed name with a label of 26 random characters.
	if err := fix("notadoorlabel", NameOptions{Mode: grant.ModeOpen, Port: 9200, Door: true, Account: &wAcct}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("door label: %v", err)
	}
	door := "abcdefghijklmnopqrstuvwxyz"
	if err := fix(door, NameOptions{Mode: grant.ModeKey, Port: 9201, Route: kRoute, Door: true, Account: &wAcct}); err != nil {
		t.Fatal(err)
	}
	if n, err := r.GetName(door + ".apps.example.test"); err != nil || !n.Door || n.Account == nil || *n.Account != wAcct || n.KeyGeneration == 0 {
		t.Fatalf("%+v %v", n, err)
	}
}

func TestMigrationFromVersion6KeepsNames(t *testing.T) {
	// Proves SPEC §7: a version-6 registry file opens at the current version with every name kept, link generations kept, no key generation, and a name's account or none as it was.
	d, err := state.Open(filepath.Join(t.TempDir(), "admin"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(d.Path(), FileName)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	p := newPair(t)
	const ins = `INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added, block_first, block_last) VALUES(?,'blue1','static',?,'port',?,?,?,'active',?,100,0,0)`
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
		{`INSERT INTO meta(key, value) VALUES('schema_version','6')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES('red1','example.test','root@red.example.test',?,'1',0)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats) VALUES('blue1','red1',?,?,?,?,'1')`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account}},
		{ins, []any{"o.example.test", "open", "8080", nil, nil, 0}},
		{ins, []any{"a.example.test", "link", "8081", "svc", 1001, 3}},
		{ins, []any{"b.example.test", "link", "8082", nil, nil, 4}},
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
	if v := schemaVersionOf(t, d); v != "11" {
		t.Fatalf("version %s", v)
	}
	for _, c := range []struct {
		name    string
		mode    grant.Mode
		gen     uint64
		account bool
	}{{"o.example.test", grant.ModeOpen, 0, false}, {"a.example.test", grant.ModeLink, 3, true}, {"b.example.test", grant.ModeLink, 4, false}} {
		n, err := r.GetName(c.name)
		if err != nil || n.Mode != c.mode || n.Generation != c.gen || n.KeyGeneration != 0 || n.Route != nil ||
			n.KeyMaxTTL != 0 || n.Door || n.Socket != "" || n.Dest.Kind != DestPort || (n.Account != nil) != c.account {
			t.Fatalf("%s: %+v %v", c.name, n, err)
		}
	}
	// A migrated name can have its links ended, and a key name can be added beside it.
	if g, err := r.RaiseGeneration("b.example.test", 50); err != nil || g != 50 && g != 5 {
		t.Fatalf("%d %v", g, err)
	}
	if err := r.AddNameWith("k.example.test", "blue1", NameOptions{Mode: grant.ModeKey, Socket: appSock, Account: &wAcct, Route: kRoute}, 60); err != nil {
		t.Fatal(err)
	}
}
