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

const (
	rid1 = "00000000000000000000000000000001"
	rid2 = "00000000000000000000000000000002"
)

// Proves SPEC §6 ("Proposed for phase M"): a registry of schema version 9 opens at version 10, every row has no request identifier, nothing else changes, and opening again changes nothing.
func TestMigrationFromVersion9AddsRequestID(t *testing.T) {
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
		{migrateV8toV9, nil},
		{`INSERT INTO meta(key, value) VALUES('schema_version','9')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES('red1','example.test','root@red.example.test',?,'1',0)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats, wildcard_authority, wildcard_account) VALUES('blue1','red1',?,?,?,?,'1',?,?)`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account, wcAuthority, wcAccount}},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added) VALUES('*.apps.example.test','blue1','wildcard','open','none','','svc',991,'active',0,100)`, nil},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added, route_path, route_methods, route_max_body, key_max_ttl, door, key_generation) VALUES(?,'blue1','fixed','key','socket','app','svc',991,'active',0,101,'/api','GET,POST',4096,3600,1,7)`, []any{door}},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added) VALUES('a.example.test','blue1','static','link','port','8080','svc',991,'active',3,102)`, nil},
		{`INSERT INTO seen_request(blue, id, hash, listed, at) VALUES('blue1',?,'h',1,103)`, []any{rid2}},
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
	if err != nil || len(got) != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, n := range got {
		if n.RequestID != "" {
			t.Errorf("%s has request %q", n.Name, n.RequestID)
		}
		if n.Name == door && (!n.Door || n.Route == nil || n.Route.Path != "/api" || n.KeyGeneration != 7 || n.KeyMaxTTL != 3600) {
			t.Errorf("unlisted changed: %+v", n)
		}
	}
	// Proves SPEC §6 ("Proposed for phase M"): a request remembered at schema 9 is kept and is not marked approved.
	if ids, err := r.RememberedRequests("blue1"); err != nil || len(ids) != 1 || ids[0] != rid2 {
		t.Fatalf("remembered %v %v", ids, err)
	}
	if ok, err := r.HasRequest("blue1", rid2); err != nil || ok {
		t.Fatalf("approved %v %v", ok, err)
	}
	// Two rows with no request identifier do not meet in the unique index,
	// and a new unlisted portal can record one.
	o := fixedDoorOpts(7000, grant.ModeLink, &otherAcct)
	o.RequestID = rid1
	d2 := randomLabel(t, names.DoorNameLen) + ".apps.example.test"
	if err := r.AddFixedWith(d2, o, 200); err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	r2, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	again, err := r2.ListNames("blue1")
	if err != nil || len(again) != 4 || schemaVersionOf(t, d) != "10" {
		t.Fatalf("second open: %v", err)
	}
	// What was stored before the second open is unchanged by it.
	for _, n := range again {
		for _, o := range got {
			if n.Name == o.Name && !reflect.DeepEqual(n, o) {
				t.Errorf("changed: %+v -> %+v", o, n)
			}
		}
	}
}

func TestRequestIDRules(t *testing.T) {
	r := wildReg(t)
	addBlue(t, r, "blue2", "red1")
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.AddWildcard("*.other.example.test", "blue2", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	door := func(zone string) string { return randomLabel(t, names.DoorNameLen) + "." + zone }
	withID := func(port int, id string) NameOptions {
		o := fixedDoorOpts(port, grant.ModeLink, &otherAcct)
		o.RequestID = id
		return o
	}
	first := door("apps.example.test")
	// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal records the request it came from, and reading it back shows it.
	if err := r.AddFixedWith(first, withID(7000, rid1), 11); err != nil {
		t.Fatal(err)
	}
	if n, err := r.GetName(first); err != nil || n.RequestID != rid1 {
		t.Fatalf("%+v %v", n, err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): the same request cannot be approved twice on one machine.
	err := r.AddFixedWith(door("apps.example.test"), withID(7001, rid1), 12)
	if !errors.Is(err, ErrExists) || !strings.Contains(err.Error(), "the request was approved already") {
		t.Fatalf("same id twice: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): the uniqueness is for each machine.
	if err := r.AddFixedWith(door("other.example.test"), withID(7002, rid1), 13); err != nil {
		t.Fatalf("same id on another machine: %v", err)
	}
	// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal made without a request records none, any number of times.
	for i := 0; i < 2; i++ {
		if err := r.AddFixedWith(door("apps.example.test"), withID(7010+i, ""), 14); err != nil {
			t.Fatal(err)
		}
	}
	// Proves SPEC §6 ("Proposed for phase M"): a request identifier is 32 lower-case hex digits.
	for _, bad := range []string{"abc", strings.Repeat("A", 32), strings.Repeat("g", 32), rid1 + "0"} {
		err := r.AddFixedWith(door("apps.example.test"), withID(7020, bad), 15)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// Proves SPEC §6 ("Proposed for phase M"): only an unlisted portal records the request it came from.
	chosen := NameOptions{Mode: grant.ModeLink, Port: 7030, RequestID: rid2}
	err = r.AddFixedWith("www.apps.example.test", chosen, 16)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "only an unlisted portal records the request it came from") {
		t.Fatalf("chosen: %v", err)
	}
	static := NameOptions{Mode: grant.ModeLink, Port: 7031, Account: &wAcct, RequestID: rid2}
	err = r.AddNameWith("s.example.test", "blue1", static, 17)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "only an unlisted portal records the request it came from") {
		t.Fatalf("static: %v", err)
	}
	if err := CheckOptions(KindFixed, chosen); err == nil {
		t.Fatal("CheckOptions accepted a chosen row with a request")
	}
	// Proves SPEC §6 ("Proposed for phase M"): the admin can ask whether a request is on a portal of a machine.
	for _, c := range []struct {
		blue, id string
		want     bool
	}{{"blue1", rid1, true}, {"blue2", rid1, true}, {"blue1", rid2, false}, {"blue2", rid2, false}} {
		got, err := r.HasRequest(c.blue, c.id)
		if err != nil || got != c.want {
			t.Errorf("%s %s: %v %v", c.blue, c.id, got, err)
		}
	}
	if _, err := r.HasRequest("nobody", rid1); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown blue: %v", err)
	}
	if _, err := r.HasRequest("blue1", "x"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad id: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal made from a request counts among the names a machine may hold.
func TestRequestPortalsCountToTheCap(t *testing.T) {
	r := wildReg(t)
	if err := r.AddWildcard(wName, "blue1", &wAcct, nil, 0, 0, 10); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < grant.MaxNames; i++ {
		o := fixedDoorOpts(7000+i, grant.ModeLink, &otherAcct)
		o.RequestID = strings.Repeat("0", 28) + string("0123456789abcdef"[i/16%16]) + string("0123456789abcdef"[i%16]) + "00"[:2]
		if err := r.AddFixedWith(randomLabel(t, names.DoorNameLen)+".apps.example.test", o, 11); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	o := fixedDoorOpts(9000, grant.ModeLink, &otherAcct)
	o.RequestID = rid2
	err := r.AddFixedWith(randomLabel(t, names.DoorNameLen)+".apps.example.test", o, 12)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "most names") {
		t.Fatalf("the forty-first: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): a request of today's shape keeps the digest it had, so requests already listed stay listed.
func TestRequestDigestPins(t *testing.T) {
	q := seenReq()
	for _, c := range []struct {
		name string
		q    grant.Request
		want string
	}{
		{"seen request", q, "8c6d3cf28d23d7735e70641c2c4ced7954ee28230dbc6768c258def7ee45754e"},
		{"link at the top port", func() grant.Request { q := q; q.Port, q.Made = 65535, 1; return q }(), "00ef256a8636decba34792a5efb5947c05faa26af291e990a4701b4f91cc67de"},
		{"open at the top port", func() grant.Request { q := q; q.Port, q.Made, q.Mode = 65535, 1, grant.ModeOpen; return q }(), "e4b7cd7b082e1d7b84bdc9f2fa8f2f53e9566bb6b56d504129d02b4931ae73ac"},
	} {
		if got := requestDigest(c.q); got != c.want {
			t.Errorf("%s: %s", c.name, got)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the digest covers every field of a request that approve signs: two requests that differ in exactly one field have two digests.
func TestRequestDigestCoversEveryField(t *testing.T) {
	route := func(path string, max int64, methods ...string) *grant.Route {
		return &grant.Route{Path: path, Methods: methods, MaxBody: max}
	}
	base := grant.Request{
		ID: rid1, Name: "", Socket: "notes", Mode: grant.ModeKey, Route: route("/api", 100, "GET", "POST"),
		Account: grant.Account{Name: "svc", UID: 1001}, Made: 1_799_999_000,
	}
	named := base
	named.Name = "a.example.test"
	port := base
	port.Socket, port.Port = "", 8080
	portNamed := port
	portNamed.Name = "a.example.test"
	cases := []struct {
		field string
		a, b  grant.Request
	}{
		{"socket vs port", base, port},
		{"socket name", base, func() grant.Request { q := base; q.Socket = "notes2"; return q }()},
		{"socket vs none", func() grant.Request { q := base; q.Mode, q.Route = grant.ModeLink, nil; return q }(), func() grant.Request {
			q := base
			q.Mode, q.Route, q.Socket, q.Port = grant.ModeLink, nil, "", 8080
			return q
		}()},
		{"route path", base, func() grant.Request { q := base; q.Route = route("/api2", 100, "GET", "POST"); return q }()},
		{"route path run into methods", func() grant.Request { q := base; q.Route = route("/a", 100, "GET"); return q }(), func() grant.Request { q := base; q.Route = route("/", 100, "aGET"); return q }()},
		{"one method more", base, func() grant.Request { q := base; q.Route = route("/api", 100, "GET", "POST", "PUT"); return q }()},
		{"one method less", base, func() grant.Request { q := base; q.Route = route("/api", 100, "GET"); return q }()},
		{"method order", base, func() grant.Request { q := base; q.Route = route("/api", 100, "POST", "GET"); return q }()},
		{"methods run together", func() grant.Request { q := base; q.Route = route("/api", 100, "GET", "POST"); return q }(), func() grant.Request { q := base; q.Route = route("/api", 100, "GETPOST"); return q }()},
		{"max body", base, func() grant.Request { q := base; q.Route = route("/api", 101, "GET", "POST"); return q }()},
		{"route absent vs present", func() grant.Request { q := base; q.Mode, q.Route = grant.ModeLink, nil; return q }(), func() grant.Request { q := base; q.Mode = grant.ModeLink; return q }()},
		{"empty name vs present", base, named},
		{"empty name vs present, port", port, portNamed},
		{"mode", base, func() grant.Request { q := base; q.Mode = grant.ModeKey + "," + grant.ModeLink; return q }()},
		{"account", base, func() grant.Request { q := base; q.Account.UID++; return q }()},
		{"made", base, func() grant.Request { q := base; q.Made++; return q }()},
	}
	for _, c := range cases {
		if requestDigest(c.a) == requestDigest(c.b) {
			t.Errorf("%s: the two requests share a digest", c.field)
		}
	}
	// The identifier is still not part of it.
	other := base
	other.ID = rid2
	if requestDigest(base) != requestDigest(other) {
		t.Error("the identifier changed the digest")
	}
}
