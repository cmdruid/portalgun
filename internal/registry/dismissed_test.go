package registry

import (
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/state"
)

func TestMigrationFromVersion3KeepsEverything(t *testing.T) {
	// Proves SPEC §6: a version-3 registry file opens at the current version with its rows kept, and can then remember dismissed requests.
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
		{`INSERT INTO meta(key, value) VALUES('schema_version','3')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES('red1','example.test','root@red.example.test',?,'1',0)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats) VALUES('blue1','red1',?,?,?,?,'1')`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account}},
		{`INSERT INTO name(name, blue, kind, mode, port, state, generation, added) VALUES('a.example.test','blue1','static','link',80,'pending',3,100)`, nil},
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
	if n, err := r.GetName("a.example.test"); err != nil || n.Generation != 3 {
		t.Fatalf("name: %+v %v", n, err)
	}
	if got, err := r.DismissedRequests("blue1"); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
	if err := r.DismissRequest("blue1", strings.Repeat("a", 32), 200); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.DismissedRequests("blue1"); !slices.Equal(got, []string{strings.Repeat("a", 32)}) {
		t.Fatalf("%v", got)
	}
}

func TestDismissRequest(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	a, b := strings.Repeat("a", 32), strings.Repeat("0", 31)+"1"
	// Proves SPEC §6: a request is dismissed by machine and identifier, twice is not an error, and what is remembered is listed in order.
	for _, id := range []string{a, b, a} {
		if err := r.DismissRequest("blue1", id, 10); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := r.DismissedRequests("blue1"); err != nil || !slices.Equal(got, []string{b, a}) {
		t.Fatalf("%v %v", got, err)
	}
	// Proves SPEC §6: another machine's dismissals are its own.
	if got, _ := r.DismissedRequests("blue2"); len(got) != 0 {
		t.Fatalf("%v", got)
	}
	// Proves SPEC §6: an unknown machine is not found and an identifier of another form is invalid.
	if err := r.DismissRequest("nosuch", a, 10); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	for _, id := range []string{"", "A" + a[1:], a[1:], a + "a", strings.Repeat("g", 32)} {
		if err := r.DismissRequest("blue1", id, 10); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: %v", id, err)
		}
	}
	if _, err := r.DismissedRequests("nosuch"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	// Proves SPEC §6: removing a machine removes its dismissals, and a machine of the same name added again starts with none.
	if err := r.RemoveBlue("blue1", 20); err != nil {
		t.Fatal(err)
	}
	addBlue(t, r, "blue1", "red1")
	if got, err := r.DismissedRequests("blue1"); err != nil || len(got) != 0 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestCheckName(t *testing.T) {
	svc := &grant.Account{Name: "svc", UID: 1001}
	rows := []struct {
		proof   string
		name    string
		zone    string
		mode    grant.Mode
		port    int
		account *grant.Account
		ok      bool
	}{
		// Proves SPEC §5: one label under the zone, open or link, a port and a good account is accepted.
		{"good", "a.example.test", "example.test", grant.ModeOpen, 8080, svc, true},
		// Proves SPEC §6 ("Proposed for phase K") K-15: a plain open name of its own may have no account.
		{"open no account", "a.example.test", "example.test", grant.ModeOpen, 8080, nil, true},
		// Proves SPEC §6 ("Proposed for phase K") K-14: a name that is not open must have an account.
		{"link no account", "a.example.test", "example.test", grant.ModeLink, 8080, nil, false},
		// Proves SPEC §5: a name in another zone is refused.
		{"other zone", "a.example.org", "example.test", grant.ModeOpen, 8080, nil, false},
		// Proves SPEC §5: two labels under the zone are refused.
		{"two labels", "a.b.example.test", "example.test", grant.ModeOpen, 8080, nil, false},
		// Proves SPEC §5: the zone itself is refused.
		{"the zone", "example.test", "example.test", grant.ModeOpen, 8080, nil, false},
		// Proves SPEC §5: a reserved label is refused.
		{"reserved", "tunnel.example.test", "example.test", grant.ModeOpen, 8080, nil, false},
		// Proves SPEC §5: a name not in canonical form is refused.
		{"capitals", "A.example.test", "example.test", grant.ModeOpen, 8080, nil, false},
		// Proves SPEC §5: a mode other than open or link is refused.
		{"mode", "a.example.test", "example.test", grant.Mode("x"), 8080, nil, false},
		// Proves SPEC §5: a port outside 1 to 65535 is refused.
		{"port", "a.example.test", "example.test", grant.ModeOpen, 65536, nil, false},
		// Proves SPEC §6: root, nobody and their numbers are refused as an account.
		{"root name", "a.example.test", "example.test", grant.ModeOpen, 8080, &grant.Account{Name: "root", UID: 1001}, false},
		{"root uid", "a.example.test", "example.test", grant.ModeOpen, 8080, &grant.Account{Name: "svc", UID: 0}, false},
		{"nobody name", "a.example.test", "example.test", grant.ModeOpen, 8080, &grant.Account{Name: "nobody", UID: 1001}, false},
		{"nobody uid", "a.example.test", "example.test", grant.ModeOpen, 8080, &grant.Account{Name: "svc", UID: 65534}, false},
	}
	for _, row := range rows {
		t.Run(row.proof, func(t *testing.T) {
			err := CheckName(row.name, row.zone, row.mode, row.port, row.account)
			if row.ok != (err == nil) || err != nil && !errors.Is(err, ErrInvalid) {
				t.Fatalf("%v", err)
			}
			if err != nil && strings.Contains(err.Error(), row.name) {
				t.Fatalf("the error repeats the name: %v", err)
			}
		})
	}
}
