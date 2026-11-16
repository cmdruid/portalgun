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

func seenReq() grant.Request {
	return grant.Request{
		ID: strings.Repeat("0", 31) + "1", Name: "a.example.test", Port: 8080, Mode: grant.ModeLink,
		Account: grant.Account{Name: "svc", UID: 1001}, Made: 1_799_999_000,
	}
}

func TestMigrationFromVersion4KeepsEverything(t *testing.T) {
	// Proves SPEC §6: a version-4 registry file opens at the current version with its rows kept, its dismissals included, and can then remember the requests it has seen.
	d, err := state.Open(filepath.Join(t.TempDir(), "admin"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(d.Path(), FileName)+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	p := newPair(t)
	id := strings.Repeat("a", 32)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{schemaV1, nil},
		{migrateV1toV2, nil},
		{migrateV2toV3, nil},
		{migrateV3toV4, nil},
		{`INSERT INTO meta(key, value) VALUES('schema_version','4')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES('red1','example.test','root@red.example.test',?,'1',0)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats) VALUES('blue1','red1',?,?,?,?,'1')`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account}},
		{`INSERT INTO name(name, blue, kind, mode, port, state, generation, added) VALUES('a.example.test','blue1','static','link',80,'pending',3,100)`, nil},
		{`INSERT INTO dismissed_request(blue, id, at) VALUES('blue1',?,150)`, []any{id}},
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
	if got, err := r.DismissedRequests("blue1"); err != nil || !slices.Equal(got, []string{id}) {
		t.Fatalf("%v %v", got, err)
	}
	if m, err := r.RememberRequest("blue1", seenReq(), true, 200); err != nil || m != RequestListed {
		t.Fatalf("%v %v", m, err)
	}
}

func TestRememberRequest(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	q := seenReq()
	recall := func(blue string, q grant.Request) RequestMemory {
		t.Helper()
		m, err := r.RecallRequest(blue, q)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	remember := func(blue string, q grant.Request, listed bool) RequestMemory {
		t.Helper()
		m, err := r.RememberRequest(blue, q, listed, 10)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	// Proves SPEC §6: a request never seen is not remembered, and recalling it records nothing.
	if m := recall("blue1", q); m != RequestUnseen {
		t.Fatalf("%v", m)
	}
	if m := recall("blue1", q); m != RequestUnseen {
		t.Fatalf("%v", m)
	}
	// Proves SPEC §6: a request acted on is remembered as seen, and once listed as listed, and stays listed.
	if m := remember("blue1", q, false); m != RequestSeen {
		t.Fatalf("%v", m)
	}
	if m := remember("blue1", q, true); m != RequestListed {
		t.Fatalf("%v", m)
	}
	if m := remember("blue1", q, false); m != RequestListed || recall("blue1", q) != RequestListed {
		t.Fatalf("%v", m)
	}
	// Proves SPEC §6: the same identifier with any of its content changed is another request, and the first content seen is kept.
	for _, change := range []func(q *grant.Request){
		func(q *grant.Request) { q.Name = "b.example.test" },
		func(q *grant.Request) { q.Port = 5432 },
		func(q *grant.Request) { q.Mode = grant.ModeOpen },
		func(q *grant.Request) { q.Account.Name = "web" },
		func(q *grant.Request) { q.Account.UID = 1002 },
		func(q *grant.Request) { q.Made++ },
	} {
		o := q
		change(&o)
		if m := recall("blue1", o); m != RequestOther {
			t.Fatalf("%+v: %v", o, m)
		}
		if m := remember("blue1", o, true); m != RequestOther {
			t.Fatalf("%+v: %v", o, m)
		}
		if m := recall("blue1", q); m != RequestListed {
			t.Fatalf("first content: %v", m)
		}
	}
	// Proves SPEC §6: another machine's memory is its own.
	if m := recall("blue2", q); m != RequestUnseen {
		t.Fatalf("%v", m)
	}
	// Proves SPEC §6: an unknown machine is not found, and an identifier of another form or a time not above zero is invalid.
	if _, err := r.RememberRequest("nosuch", q, true, 10); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := r.RecallRequest("nosuch", q); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	bad := q
	bad.ID = strings.Repeat("A", 32)
	if _, err := r.RememberRequest("blue1", bad, true, 10); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := r.RecallRequest("blue1", bad); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := r.RememberRequest("blue1", q, true, 0); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	// Proves SPEC §6: removing a machine removes what is remembered of its requests, and a machine of the same name added again starts with nothing.
	if err := r.RemoveBlue("blue1", 20); err != nil {
		t.Fatal(err)
	}
	addBlue(t, r, "blue1", "red1")
	if m := recall("blue1", q); m != RequestUnseen {
		t.Fatalf("%v", m)
	}
}

// Proves SPEC §5: a name is held back from a blue exactly when AddName would refuse it that machine as held back: held by another machine and not released; never for the machine that held it, nor for a name never held.
func TestHeldBackFor(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	const nm = "a.example.test"
	held := func(blue string) bool {
		t.Helper()
		h, err := r.HeldBackFor(nm, blue)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	if held("blue1") || held("blue2") {
		t.Fatal("a name never held is held back")
	}
	if err := r.AddName(nm, "blue1", grant.ModeOpen, 80, nil, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName(nm, 11); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(nm, 12); err != nil {
		t.Fatal(err)
	}
	if held("blue1") || !held("blue2") {
		t.Fatalf("blue1 %v, blue2 %v", held("blue1"), held("blue2"))
	}
	if err := r.AddName(nm, "blue2", grant.ModeOpen, 80, nil, 13); !errors.Is(err, ErrHeldBack) {
		t.Fatal(err)
	}
	if _, err := r.HeldBackFor(nm, "nosuch"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := r.Release(nm, 14); err != nil {
		t.Fatal(err)
	}
	if held("blue2") {
		t.Fatal("released, still held back")
	}
}

func TestRequestDigest(t *testing.T) {
	q := seenReq()
	// Proves SPEC §6: the digest of a request's content does not depend on its identifier.
	o := q
	o.ID = strings.Repeat("f", 32)
	if requestDigest(q) != requestDigest(o) {
		t.Fatal("the identifier changed the digest")
	}
	// Proves SPEC §6: content that runs one field into the next gives another digest.
	a, b := q, q
	a.Name, a.Account.Name = "ab.example.test", "c"
	b.Name, b.Account.Name = "a", "b.example.testc"
	if requestDigest(a) == requestDigest(b) {
		t.Fatal("fields run together")
	}
	if d := requestDigest(q); len(d) != 64 || strings.Trim(d, "0123456789abcdef") != "" {
		t.Fatalf("%q", d)
	}
}
