package registry

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/state"
)

func heldOf(t *testing.T, serial int64) grant.Held {
	t.Helper()
	return grant.Held{Serial: serial, Hash: hash(t)}
}

func iss(t *testing.T, serial, signed, expires int64) Issued {
	t.Helper()
	return Issued{Held: heldOf(t, serial), Signed: signed, Expires: expires}
}

func schemaVersionOf(t *testing.T, d *state.Dir) string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(d.Path(), FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var v string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMigrationFromVersion1(t *testing.T) {
	// Proves SPEC §7: a version-1 registry file is upgraded to the current version with everything in it kept.
	d, err := state.Open(filepath.Join(t.TempDir(), "admin"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(d.Path(), FileName)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	p := newPair(t)
	tk := edKey(t)
	h := hash(t)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{schemaV1, nil},
		{`INSERT INTO meta(key, value) VALUES('schema_version','1'),('grant_lifetime','7200')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending, push_attempted, push_at, push_outcome, push_detail, push_stmt_serial, push_stmt_hash, push_stmt_signed)
			VALUES('red1','example.test','root@red.example.test',?,'1',0,1,50,'accepted','ok',5,?,40)`, []any{tk, h}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats) VALUES('blue1','red1',?,?,?,?,'1')`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account}},
		{`INSERT INTO name(name, blue, kind, mode, port, account_name, account_uid, state, generation, added)
			VALUES('app.example.test','blue1','static','link',8080,'svc',1000,'active',1,100)`, nil},
		{`INSERT INTO history(name, blue, portal_key, certificate_key, account, from_time) VALUES('app.example.test','blue1',?,?,?,101)`,
			[]any{p.PortalKey, p.CertificateKey, p.Account}},
		{`INSERT INTO held_back(name, portal_key) VALUES('old.example.test',?)`, []any{p.PortalKey}},
		{`INSERT INTO blue_grant(blue, serial, hash, signed, expires, left_out, reason) VALUES('blue1',6,?,41,9000,0,'')`, []any{h}},
		{`INSERT INTO action(at, text) VALUES(300,'did things')`, nil},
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
	red, err := r.GetRed("red1")
	if err != nil || red.Zone != "example.test" || red.Pending || red.Added != 0 || len(red.NameServers) != 0 || len(red.DS) != 0 {
		t.Fatalf("red: %+v %v", red, err)
	}
	b, err := r.GetBlue("blue1")
	if err != nil || b.Added != 0 || b.Pair.PortalKey != p.PortalKey {
		t.Fatalf("blue: %+v %v", b, err)
	}
	if n, err := r.GetName("app.example.test"); err != nil || n.State != StateActive || n.Port != 8080 {
		t.Fatalf("name: %+v %v", n, err)
	}
	if hs, err := r.History("app.example.test"); err != nil || len(hs) != 1 {
		t.Fatalf("history: %+v %v", hs, err)
	}
	if ok, err := r.HeldBack("old.example.test"); err != nil || !ok {
		t.Fatalf("held back: %v %v", ok, err)
	}
	if g, err := r.PushedGrants("red1"); err != nil || len(g) != 1 || g[0].Held.Serial != 6 {
		t.Fatalf("grants: %+v %v", g, err)
	}
	if a, err := r.Actions(5); err != nil || len(a) != 1 {
		t.Fatalf("actions: %+v %v", a, err)
	}
	if l, err := r.GrantLifetime(); err != nil || l != 7200 {
		t.Fatalf("lifetime: %d %v", l, err)
	}
	if g, err := r.IssuedGrants("blue1"); err != nil || len(g) != 0 {
		t.Fatalf("issued grants: %+v %v", g, err)
	}
	if s, err := r.IssuedStatements("red1"); err != nil || len(s) != 0 {
		t.Fatalf("issued statements: %+v %v", s, err)
	}
	if _, ok, err := r.Report("blue1"); err != nil || ok {
		t.Fatalf("report: %v %v", ok, err)
	}
	if _, ok, err := r.GetCheckMemory("blue1"); err != nil || ok {
		t.Fatalf("memory: %v %v", ok, err)
	}
	// The new tables work on the migrated file.
	if err := r.SetZoneRecords("red1", []string{"ns1.example.test"}, []string{"1 2 3 abc"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SaveReport("blue1", []byte("x"), 5, 6); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §7: a fresh file is created at the current version.
	d2, err := state.Open(filepath.Join(t.TempDir(), "fresh"))
	if err != nil {
		t.Fatal(err)
	}
	r2, err := Open(d2)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Close()
	if v := schemaVersionOf(t, d2); v != "11" {
		t.Fatalf("fresh version %s", v)
	}
}

func TestIssuedRefusals(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addRed(t, r, "red2", "other.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red2")
	good := func() Issued { return iss(t, 1, 100, 200) }
	rows := []struct {
		proof string
		red   string
		at    int64
		stmt  Issued
		gs    []IssuedGrant
		want  error
	}{
		// Proves SPEC §9: the registry remembers every grant it signed until it has expired (a good record is accepted).
		{"ok", "red1", 100, good(), []IssuedGrant{{Blue: "blue1", Issued: good()}}, nil},
		// Proves SPEC §9: a time is above zero.
		{"time", "red1", 0, good(), nil, ErrInvalid},
		// Proves SPEC §9: an issued item has a valid serial number.
		{"serial", "red1", 100, Issued{Held: grant.Held{Serial: 0, Hash: hash(t)}, Signed: 1, Expires: 2}, nil, ErrInvalid},
		// Proves SPEC §9: an issued item has a valid hash.
		{"hash", "red1", 100, Issued{Held: grant.Held{Serial: 1, Hash: "nope"}, Signed: 1, Expires: 2}, nil, ErrInvalid},
		// Proves SPEC §9: an issued item expires after it is signed.
		{"expires", "red1", 100, Issued{Held: heldOf(t, 1), Signed: 5, Expires: 5}, nil, ErrInvalid},
		// Proves SPEC §9: an issued item is signed at a time above zero.
		{"signed", "red1", 100, Issued{Held: heldOf(t, 1), Signed: 0, Expires: 5}, nil, ErrInvalid},
		// Proves SPEC §9: a grant's expiry is after its signing.
		{"grant expires", "red1", 100, good(), []IssuedGrant{{Blue: "blue1", Issued: Issued{Held: heldOf(t, 2), Signed: 9, Expires: 3}}}, ErrInvalid},
		// Proves SPEC §9: a grant is for a blue of that red.
		{"foreign blue", "red1", 100, good(), []IssuedGrant{{Blue: "blue2", Issued: good()}}, ErrInvalid},
		// Proves SPEC §9: a grant is for a blue that exists.
		{"no blue", "red1", 100, good(), []IssuedGrant{{Blue: "ghost", Issued: good()}}, ErrInvalid},
		// Proves SPEC §9: the red must exist.
		{"no red", "ghost", 100, good(), nil, ErrNotFound},
	}
	for _, c := range rows {
		if err := r.RecordIssued(c.red, c.at, c.stmt, c.gs); !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("%s: got %v want %v", c.proof, err, c.want)
		}
	}
	// A refused call records nothing: only the "ok" row's data is there.
	if g, _ := r.IssuedGrants("blue1"); len(g) != 1 {
		t.Fatalf("%d grants", len(g))
	}
	if s, _ := r.IssuedStatements("red1"); len(s) != 1 {
		t.Fatalf("%d statements", len(s))
	}
	if _, err := r.IssuedGrants("ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := r.IssuedStatements("ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestIssuedOrderPruneAndDuplicates(t *testing.T) {
	// Proves SPEC §9: the registry remembers every grant it signed until it has expired.
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addRed(t, r, "red2", "other.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red2")
	const day = 86400
	at := int64(1_000_000)
	old := iss(t, 1, 10, at-day-1) // just outside the margin
	edge := iss(t, 2, 11, at-day)  // just inside
	other := iss(t, 9, 10, at-day-1)
	if err := r.RecordIssued("red2", 5, other, []IssuedGrant{{Blue: "blue2", Issued: other}}); err != nil {
		t.Fatal(err)
	}
	if err := r.RecordIssued("red1", 5, old, []IssuedGrant{{Blue: "blue1", Issued: old}, {Blue: "blue1", Issued: edge}}); err != nil {
		t.Fatal(err)
	}
	if g, _ := r.IssuedGrants("blue1"); len(g) != 2 {
		t.Fatalf("both kept at first: %+v", g)
	}
	newer := iss(t, 3, 500, at+100)
	same := iss(t, 4, 500, at+100) // same signing time, higher serial sorts first
	if err := r.RecordIssued("red1", at, newer, []IssuedGrant{{Blue: "blue1", Issued: newer}, {Blue: "blue1", Issued: same}, {Blue: "blue1", Issued: newer}}); err != nil {
		t.Fatal(err)
	}
	g, err := r.IssuedGrants("blue1")
	if err != nil || len(g) != 3 {
		t.Fatalf("%+v %v", g, err)
	}
	if g[0].Held != same.Held || g[1].Held != newer.Held || g[2].Held != edge.Held {
		t.Fatalf("order: %+v", g)
	}
	s, _ := r.IssuedStatements("red1")
	if len(s) != 1 || s[0].Held != newer.Held {
		t.Fatalf("statements: %+v", s)
	}
	// The statement that expired just outside the margin was pruned.
	if err := r.RecordIssued("red1", at, newer, nil); err != nil {
		t.Fatal(err)
	}
	if s, _ := r.IssuedStatements("red1"); len(s) != 1 {
		t.Fatalf("recording twice is one row: %+v", s)
	}
	// Another red's rows are not pruned by this red's call.
	if g, _ := r.IssuedGrants("blue2"); len(g) != 1 {
		t.Fatalf("other red pruned: %+v", g)
	}
	// One more second and the edge grant is outside the margin.
	if err := r.RecordIssued("red1", at+1, newer, nil); err != nil {
		t.Fatal(err)
	}
	if g, _ := r.IssuedGrants("blue1"); len(g) != 2 {
		t.Fatalf("edge not pruned: %+v", g)
	}
}

func TestIssuedAndReportsGoWithTheirOwners(t *testing.T) {
	// Proves SPEC §9: what is held for a blue goes when the machine is removed or paired again, and for a red when it is removed.
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	fill := func() {
		t.Helper()
		st := iss(t, 1, 100, 1_000_000)
		gs := []IssuedGrant{{Blue: "blue1", Issued: iss(t, 2, 100, 1_000_000)}, {Blue: "blue2", Issued: iss(t, 3, 100, 1_000_000)}}
		if err := r.RecordIssued("red1", 100, st, gs); err != nil {
			t.Fatal(err)
		}
		for _, b := range []string{"blue1", "blue2"} {
			if _, err := r.SaveReport(b, []byte("env"), 50, 60); err != nil {
				t.Fatal(err)
			}
			if err := r.SetCheckMemory(b, CheckMemory{Alarms: 1, At: 70}); err != nil {
				t.Fatal(err)
			}
		}
	}
	has := func(b string) (int, bool, bool) {
		t.Helper()
		g, err := r.IssuedGrants(b)
		if err != nil {
			t.Fatal(err)
		}
		_, rep, err := r.Report(b)
		if err != nil {
			t.Fatal(err)
		}
		_, mem, err := r.GetCheckMemory(b)
		if err != nil {
			t.Fatal(err)
		}
		return len(g), rep, mem
	}
	fill()
	if err := r.RePair("blue1", newPair(t), 200); err != nil {
		t.Fatal(err)
	}
	if n, rep, mem := has("blue1"); n != 0 || rep || mem {
		t.Fatalf("re-paired blue keeps: %d %v %v", n, rep, mem)
	}
	if n, rep, mem := has("blue2"); n != 1 || !rep || !mem {
		t.Fatalf("other blue lost: %d %v %v", n, rep, mem)
	}
	if s, _ := r.IssuedStatements("red1"); len(s) != 1 {
		t.Fatal("statement lost by re-pair")
	}
	if err := r.RemoveBlue("blue2", 300); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveBlue("blue1", 300); err != nil {
		t.Fatal(err)
	}
	// Re-add and check nothing came back.
	addBlue(t, r, "blue2", "red1")
	if n, rep, mem := has("blue2"); n != 0 || rep || mem {
		t.Fatalf("removed blue came back: %d %v %v", n, rep, mem)
	}
	if err := r.RemoveBlue("blue2", 400); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveRed("red1"); err != nil {
		t.Fatal(err)
	}
	addRed(t, r, "red1", "example.test")
	if s, err := r.IssuedStatements("red1"); err != nil || len(s) != 0 {
		t.Fatalf("statements survived: %+v %v", s, err)
	}
}

func TestSaveReport(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	// Proves SPEC §9: the admin keeps the newest report it has seen for each machine, by the report's own time.
	steps := []struct {
		env        string
		time, seen int64
		kept       bool
		want       string
	}{
		{"first", 100, 1000, true, "first"},
		{"older", 99, 1001, false, "first"},
		{"same", 100, 1002, false, "first"},
		{"newer", 101, 1003, true, "newer"},
	}
	for _, s := range steps {
		kept, err := r.SaveReport("blue1", []byte(s.env), s.time, s.seen)
		if err != nil || kept != s.kept {
			t.Fatalf("%s: %v %v", s.env, kept, err)
		}
		got, ok, err := r.Report("blue1")
		if err != nil || !ok || string(got.Envelope) != s.want {
			t.Fatalf("%s: %+v %v %v", s.env, got, ok, err)
		}
	}
	got, _, _ := r.Report("blue1")
	if got.Time != 101 || got.Seen != 1003 {
		t.Fatalf("%+v", got)
	}
	// Proves SPEC §9: a report is 1 to 400000 bytes, and times are above zero.
	refusals := []struct {
		name       string
		env        []byte
		time, seen int64
		want       error
	}{
		{"blue1", nil, 5, 5, ErrInvalid},
		{"blue1", make([]byte, MaxReport+1), 5, 5, ErrInvalid},
		{"blue1", []byte("x"), 0, 5, ErrInvalid},
		{"blue1", []byte("x"), 5, 0, ErrInvalid},
		{"ghost", []byte("x"), 5, 5, ErrNotFound},
	}
	for i, c := range refusals {
		if kept, err := r.SaveReport(c.name, c.env, c.time, c.seen); !errors.Is(err, c.want) || kept {
			t.Errorf("row %d: %v %v", i, kept, err)
		}
	}
	// Proves SPEC §9: a report of the greatest size is kept whole.
	big := bytes.Repeat([]byte{0, 255, 7}, MaxReport/3)
	big = append(big, 1)
	if kept, err := r.SaveReport("blue1", big, 500, 500); err != nil || !kept {
		t.Fatal(kept, err)
	}
	if got, _, _ := r.Report("blue1"); !bytes.Equal(got.Envelope, big) {
		t.Fatal("report changed")
	}
	if _, _, err := r.Report("ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, ok, err := func() (StoredReport, bool, error) { addBlue(t, r, "blue2", "red1"); return r.Report("blue2") }(); ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestCheckMemory(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	// Proves SPEC §9: check remembers what it saw of each blue.
	m := CheckMemory{GrantsRefused: 1, Displacements: 2, Alarms: 3, RedDisplaced: 1<<64 - 1, StateCreated: 77, At: 88}
	if err := r.SetCheckMemory("blue1", m); err != nil {
		t.Fatal(err)
	}
	got, ok, err := r.GetCheckMemory("blue1")
	if err != nil || !ok || got != m {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	m.Alarms = 9
	if err := r.SetCheckMemory("blue1", m); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := r.GetCheckMemory("blue1"); got != m {
		t.Fatalf("not replaced: %+v", got)
	}
	// Proves SPEC §9: a check time is above zero, a state creation time is not negative, the blue exists.
	if err := r.SetCheckMemory("blue1", CheckMemory{At: 0}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.SetCheckMemory("blue1", CheckMemory{At: 1, StateCreated: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.SetCheckMemory("ghost", CheckMemory{At: 1}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, _, err := r.GetCheckMemory("ghost"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestAddedTimes(t *testing.T) {
	// Proves SPEC §9: the registry records when a blue was added.
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	if err := r.AddBlueAt("blue1", "red1", newPair(t), 1234); err != nil {
		t.Fatal(err)
	}
	if b, _ := r.GetBlue("blue1"); b.Added != 1234 {
		t.Fatalf("%+v", b)
	}
	// Proves SPEC §9: a time is above zero.
	if err := r.AddBlueAt("blue2", "red1", newPair(t), 0); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	// Proves SPEC §9: AddBlueAt has every rule of the old AddBlue.
	if err := r.AddBlueAt("blue1", "red1", newPair(t), 5); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	if err := r.AddBlueAt("blue2", "ghost", newPair(t), 5); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestSignedRed(t *testing.T) {
	r := newReg(t)
	ds := []string{"2 8 2 BBBB", "1 8 2 AAAA"}
	ns := []string{"ns2.example.net", "ns1.example.net"}
	// Proves SPEC §9: a zone's name servers and DS records are recorded when its host is, sorted.
	if err := r.AddSignedRed("red1", "example.test", "root@h.example.test", edKey(t), ns, ds, 4321); err != nil {
		t.Fatal(err)
	}
	x, err := r.GetRed("red1")
	if err != nil || x.Added != 4321 || !x.Pending {
		t.Fatalf("%+v %v", x, err)
	}
	if strings.Join(x.NameServers, ",") != "ns1.example.net,ns2.example.net" || strings.Join(x.DS, "|") != "1 8 2 AAAA|2 8 2 BBBB" {
		t.Fatalf("%+v", x)
	}
	if l, _ := r.ListReds(); len(l) != 1 || len(l[0].DS) != 2 {
		t.Fatalf("%+v", l)
	}
	// Proves SPEC §4: AddRed still works and records no DNS.
	if err := r.AddRed("red2", "other.test", "h", edKey(t)); err != nil {
		t.Fatal(err)
	}
	if y, _ := r.GetRed("red2"); y.Added != 0 || len(y.NameServers) != 0 || len(y.DS) != 0 {
		t.Fatalf("%+v", y)
	}
	long := strings.Repeat("a", 201)
	many := func(n int, f func(i int) string) []string {
		var s []string
		for i := 0; i < n; i++ {
			s = append(s, f(i))
		}
		return s
	}
	n16 := many(16, func(i int) string { return "ns" + string(rune('a'+i)) + ".example.net" })
	d16 := many(16, func(i int) string { return "ds" + string(rune('a'+i)) })
	rows := []struct {
		proof string
		ns    []string
		ds    []string
		at    int64
		want  error
	}{
		// Proves SPEC §9: a zone with no DS record is not recorded.
		{"no ds", ns, nil, 5, ErrInvalid},
		// Proves SPEC §9: a zone has at least one name server.
		{"no ns", nil, ds, 5, ErrInvalid},
		// Proves SPEC §9: a zone has at most 16 name servers.
		{"17 ns", append(append([]string{}, n16...), "ns-extra.example.net"), ds, 5, ErrInvalid},
		// Proves SPEC §9: a zone has at most 16 DS records.
		{"17 ds", ns, append(append([]string{}, d16...), "dsx"), 5, ErrInvalid},
		// Proves SPEC §9: a name server is a valid name.
		{"bad ns", []string{"not a name"}, ds, 5, ErrInvalid},
		// Proves SPEC §9: a name server is listed once.
		{"dup ns", []string{"ns1.example.net", "ns1.example.net"}, ds, 5, ErrInvalid},
		// Proves SPEC §9: a DS record is listed once.
		{"dup ds", ns, []string{"x", "x"}, 5, ErrInvalid},
		// Proves SPEC §9: a DS record is at least one byte.
		{"empty ds text", ns, []string{""}, 5, ErrInvalid},
		// Proves SPEC §9: a DS record is at most 200 bytes.
		{"long ds", ns, []string{long}, 5, ErrInvalid},
		// Proves SPEC §9: a DS record is printable ASCII.
		{"ctl ds", ns, []string{"a\nb"}, 5, ErrInvalid},
		// Proves SPEC §9: a DS record is ASCII.
		{"high ds", ns, []string{"é"}, 5, ErrInvalid},
		// Proves SPEC §9: a time is above zero.
		{"time", ns, ds, 0, ErrInvalid},
		// Proves SPEC §9: 16 name servers and 16 DS records of 200 bytes are accepted.
		{"max", n16, append(d16[:15:15], strings.Repeat(" ", 200)), 5, nil},
	}
	for i, c := range rows {
		name := "r" + string(rune('a'+i))
		zone := name + ".test"
		err := r.AddSignedRed(name, zone, "h", edKey(t), c.ns, c.ds, c.at)
		if !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("%s: %v", c.proof, err)
		}
		if c.want != nil {
			if _, err := r.GetRed(name); !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: refused red was recorded", c.proof)
			}
		}
	}
	// Proves SPEC §9: an empty DS list is refused with a text saying the zone has no DS record.
	err = r.AddSignedRed("zz", "zz.test", "h", edKey(t), ns, nil, 5)
	if err == nil || !strings.Contains(err.Error(), "no DS record") {
		t.Fatal(err)
	}
	// Proves SPEC §4: AddSignedRed has every rule of AddRed.
	if err := r.AddSignedRed("red1", "q.test", "h", edKey(t), ns, ds, 5); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	if err := r.AddSignedRed("red9", "sub.example.test", "h", edKey(t), ns, ds, 5); !errors.Is(err, ErrExists) {
		t.Fatal(err)
	}
	if err := r.AddSignedRed("Bad", "q.test", "h", edKey(t), ns, ds, 5); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestSetZoneRecords(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	clearPending(t, r, "red1")
	// Proves SPEC §9: the recorded DNS can be replaced for a later re-check, without making the red pending.
	if err := r.SetZoneRecords("red1", []string{"b.example.net", "a.example.net"}, []string{"z", "y"}); err != nil {
		t.Fatal(err)
	}
	x, _ := r.GetRed("red1")
	if x.Pending || strings.Join(x.NameServers, ",") != "a.example.net,b.example.net" || strings.Join(x.DS, ",") != "y,z" || x.Added != 0 {
		t.Fatalf("%+v", x)
	}
	// Proves SPEC §9: SetZoneRecords has the rules of AddSignedRed.
	if err := r.SetZoneRecords("red1", []string{"a.example.net"}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.SetZoneRecords("red1", nil, []string{"z"}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.SetZoneRecords("red1", []string{"a.example.net", "a.example.net"}, []string{"z"}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := r.SetZoneRecords("ghost", []string{"a.example.net"}, []string{"z"}); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if y, _ := r.GetRed("red1"); strings.Join(y.DS, ",") != "y,z" {
		t.Fatalf("refused call changed things: %+v", y)
	}
}

func TestV2KeepsEverythingAcrossReopen(t *testing.T) {
	// Proves SPEC §9: closing and opening the registry keeps what the admin signed, the reports and the recorded DNS.
	path := filepath.Join(t.TempDir(), "admin")
	r, _ := openDir(t, path)
	if err := r.AddSignedRed("red1", "example.test", "h", edKey(t), []string{"ns.example.net"}, []string{"1 2 3 4"}, 50); err != nil {
		t.Fatal(err)
	}
	if err := r.AddBlueAt("blue1", "red1", newPair(t), 60); err != nil {
		t.Fatal(err)
	}
	st := iss(t, 1, 100, 5000)
	gr := iss(t, 2, 100, 5000)
	if err := r.RecordIssued("red1", 100, st, []IssuedGrant{{Blue: "blue1", Issued: gr}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SaveReport("blue1", []byte{0, 1, 2}, 90, 95); err != nil {
		t.Fatal(err)
	}
	m := CheckMemory{GrantsRefused: 4, StateCreated: 3, At: 99}
	if err := r.SetCheckMemory("blue1", m); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r2, _ := openDir(t, path)
	x, _ := r2.GetRed("red1")
	b, _ := r2.GetBlue("blue1")
	if x.Added != 50 || len(x.NameServers) != 1 || x.DS[0] != "1 2 3 4" || b.Added != 60 {
		t.Fatalf("%+v %+v", x, b)
	}
	if s, _ := r2.IssuedStatements("red1"); len(s) != 1 || s[0] != st {
		t.Fatalf("%+v", s)
	}
	if g, _ := r2.IssuedGrants("blue1"); len(g) != 1 || g[0] != gr {
		t.Fatalf("%+v", g)
	}
	if rep, ok, _ := r2.Report("blue1"); !ok || !bytes.Equal(rep.Envelope, []byte{0, 1, 2}) || rep.Time != 90 || rep.Seen != 95 {
		t.Fatalf("%+v", rep)
	}
	if got, ok, _ := r2.GetCheckMemory("blue1"); !ok || got != m {
		t.Fatalf("%+v", got)
	}
}

func TestV2ErrorsDoNotRepeatInput(t *testing.T) {
	// Proves SPEC §7: no error contains any part of what the caller passed in.
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	secret := "zq9secretword"
	badHeld := Issued{Held: grant.Held{Serial: 1, Hash: secret}, Signed: 1, Expires: 2}
	var errs []error
	errs = append(errs, r.RecordIssued(secret, 1, iss(t, 1, 1, 2), nil))
	errs = append(errs, r.RecordIssued("red1", 1, badHeld, nil))
	errs = append(errs, r.RecordIssued("red1", 1, iss(t, 1, 1, 2), []IssuedGrant{{Blue: secret, Issued: iss(t, 2, 1, 2)}}))
	_, e := r.IssuedGrants(secret)
	errs = append(errs, e)
	_, e = r.IssuedStatements(secret)
	errs = append(errs, e)
	_, e = r.SaveReport(secret, []byte(secret), 1, 1)
	errs = append(errs, e)
	_, e = r.SaveReport("blue1", nil, 1, 1)
	errs = append(errs, e)
	_, _, e = r.Report(secret)
	errs = append(errs, e)
	errs = append(errs, r.SetCheckMemory(secret, CheckMemory{At: 1}))
	_, _, e = r.GetCheckMemory(secret)
	errs = append(errs, e)
	errs = append(errs, r.AddSignedRed("x", "q.test", "h", edKey(t), []string{secret + " !"}, []string{"a"}, 1))
	errs = append(errs, r.AddSignedRed("x", "q.test", "h", edKey(t), []string{"a.example.net"}, []string{secret + "\n"}, 1))
	errs = append(errs, r.AddSignedRed(secret+"!", "q.test", "h", edKey(t), []string{"a.example.net"}, []string{"a"}, 1))
	errs = append(errs, r.SetZoneRecords(secret, []string{"a.example.net"}, []string{"a"}))
	errs = append(errs, r.SetZoneRecords("red1", []string{secret + " !"}, []string{"a"}))
	errs = append(errs, r.AddBlueAt(secret+"!", "red1", newPair(t), 1))
	for i, err := range errs {
		if err == nil {
			t.Errorf("error %d is nil", i)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error %d repeats input: %v", i, err)
		}
	}
}
