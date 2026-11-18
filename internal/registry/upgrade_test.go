package registry

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/state"
)

// credentialV11 is the table of credentials that schema version 11 added
// to version 10, as the build that made version 11 wrote it.
const credentialV11 = `
CREATE TABLE credential (
  id TEXT PRIMARY KEY, name TEXT NOT NULL REFERENCES name(name) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('key','link')), hash TEXT NOT NULL UNIQUE,
  made INTEGER NOT NULL, expires INTEGER NOT NULL, payload TEXT NOT NULL,
  since INTEGER NOT NULL DEFAULT 0, uses INTEGER NOT NULL DEFAULT 0,
  session INTEGER NOT NULL DEFAULT 0, idle INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
CREATE INDEX credential_name ON credential(name);
`

// The live shape's distinctive values.
const (
	liveAccount     = "https://ca.example.test/acct/live-first-7731"
	liveWildAuth    = "ca2.example.test"
	liveWildAccount = "https://ca2.example.test/acct/live-wild-4402"
	liveSerial      = "1800000917"
	liveSocket      = "/run/example/example.sock"
)

type stmt struct {
	sql  string
	args []any
}

// oldFile writes a registry file at schema version 10 in a new admin
// directory, from testdata/schema10.sql and the statements given, and
// returns the directory and the file's path.
func oldFile(t *testing.T, stmts []stmt) (*state.Dir, string) {
	t.Helper()
	d, err := state.Open(filepath.Join(t.TempDir(), "admin"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.Path(), FileName)
	ddl, err := os.ReadFile(filepath.Join("testdata", "schema10.sql"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	all := append([]stmt{{string(ddl), nil}, {`INSERT INTO meta(key, value) VALUES('schema_version', '10')`, nil}}, stmts...)
	for _, q := range all {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%v: %s", err, q.sql)
		}
	}
	return d, path
}

// liveShape is the rows of a registry in the shape of the live one: one
// gateway with a recorded statement and serial counters well above 1; one
// machine with its first account and its wildcard's account set, its
// pairing, its grants and a stored report; an active wildcard with an
// account and a port block; under it an unlisted key portal on the old
// socket name "svc" with a route, an account, a key generation and the
// request it came from; two named portals on ports, one public, one link
// with an account; a random name; and rows in every table of requests and
// generations. It returns the statements and the unlisted portal's name.
func liveShape(t *testing.T) ([]stmt, string) {
	t.Helper()
	p := newPair(t)
	unlisted := randomLabel(t, names.DoorNameLen) + ".door.example.test"
	random := randomLabel(t, names.DoorNameLen) + ".door.example.test"
	h1, h2, h3 := hash(t), hash(t), hash(t)
	return []stmt{
		{`INSERT INTO meta(key, value) VALUES('signer_kind', 'file'), ('signer_key', ?), ('last_serial', ?), ('newest_signed', '1800000900'), ('grant_lifetime', '2592000')`, []any{ecKey(t), liveSerial}},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending, push_attempted, push_at, push_outcome, push_detail, push_stmt_serial, push_stmt_hash, push_stmt_signed, added, name_servers, ds)
			VALUES('gw', 'example.test', 'push@gw.example.test', ?, '1,2', 0, 1, 1800000901, 'accepted', '', ?, ?, 1800000900, 1700000000, '["ns1.example.test","ns2.example.test"]', '["12345 13 2 ABCDEF"]')`, []any{edKey(t), liveSerial, h1}},
		{`INSERT INTO issued_statement(red, hash, serial, signed, expires) VALUES('gw', ?, ?, 1800000900, 1802592900)`, []any{h1, liveSerial}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats, added, wildcard_authority, wildcard_account)
			VALUES('jail', 'gw', ?, ?, ?, ?, '1,2', 1700000100, ?, ?)`, []any{p.PortalKey, p.CertificateKey, p.Authority, liveAccount, liveWildAuth, liveWildAccount}},
		{`INSERT INTO blue_grant(blue, serial, hash, signed, expires, left_out, reason) VALUES('jail', 1800000916, ?, 1800000899, 1802592899, 0, '')`, []any{h2}},
		{`INSERT INTO issued_grant(blue, hash, serial, signed, expires) VALUES('jail', ?, 1800000916, 1800000899, 1802592899), ('jail', ?, 1800000915, 1800000800, 1802592800)`, []any{h2, h3}},
		{`INSERT INTO report(blue, envelope, report_time, seen) VALUES('jail', X'7b226f6c64227d', 1800000950, 1800000951)`, nil},
		{`INSERT INTO check_memory(blue, grants_refused, displacements, alarms, red_displaced, state_created, at) VALUES('jail', 2, 1, 3, 0, 1700000200, 1800000952)`, nil},
		{`INSERT INTO name(name, blue, kind, mode, account_name, account_uid, state, generation, added, dest_kind, dest_value, block_first, block_last)
			VALUES('*.door.example.test', 'jail', 'wildcard', 'open', 'svc', 1001, 'active', 0, 1700000300, 'none', '', 20000, 20009)`, nil},
		{`INSERT INTO name(name, blue, kind, mode, account_name, account_uid, state, generation, added, dest_kind, dest_value, route_path, route_methods, route_max_body, key_max_ttl, door, key_generation, request_id)
			VALUES(?, 'jail', 'fixed', 'key', 'svc', 1001, 'active', 0, 1700000400, 'socket', 'svc', '/api/', 'GET,POST', 1048576, 2592000, 1, 5, 'req-0001')`, []any{unlisted}},
		{`INSERT INTO name(name, blue, kind, mode, state, generation, added, dest_kind, dest_value) VALUES('shop.example.test', 'jail', 'static', 'open', 'active', 0, 1700000500, 'port', '8080')`, nil},
		{`INSERT INTO name(name, blue, kind, mode, account_name, account_uid, state, generation, added, dest_kind, dest_value)
			VALUES('notes.example.test', 'jail', 'static', 'link', 'alice', 1002, 'active', 4, 1700000600, 'port', '8081')`, nil},
		{`INSERT INTO name(name, blue, kind, mode, account_name, account_uid, state, generation, added, dest_kind, dest_value)
			VALUES(?, 'jail', 'random', 'open', 'svc', 1001, 'active', 0, 1700000700, 'port', '20001')`, []any{random}},
		{`INSERT INTO history(name, blue, portal_key, certificate_key, account, from_time, to_time) VALUES
			('*.door.example.test', 'jail', ?1, ?2, ?3, 1700000301, NULL), (?4, 'jail', ?1, ?2, ?3, 1700000401, NULL),
			('shop.example.test', 'jail', ?1, ?2, ?3, 1700000501, NULL), ('notes.example.test', 'jail', ?1, ?2, ?3, 1700000601, NULL),
			('gone.example.test', 'jail', ?1, ?2, ?3, 1600000000, 1600000500)`, []any{p.PortalKey, p.CertificateKey, liveAccount, unlisted}},
		{`INSERT INTO held_back(name, portal_key, released, released_at) VALUES('kept.example.test', ?, 0, 0)`, []any{edKey(t)}},
		{`INSERT INTO action(at, text) VALUES(1700000001, 'gateway add gw'), (1800000900, 'push gw')`, nil},
		{`INSERT INTO name_generation(name, highest, highest_key) VALUES('notes.example.test', 4, 0), (?, 0, 5)`, []any{unlisted}},
		{`INSERT INTO seen_request(blue, id, hash, listed, at, approved) VALUES('jail', 'req-0001', 'h', 1, 1700000390, 1)`, nil},
		{`INSERT INTO dismissed_request(blue, id, at) VALUES('jail', 'req-0002', 1700000391)`, nil},
	}, unlisted
}

// rowsOf returns every row the query gives, each value quoted, one row a
// line.
func rowsOf(t *testing.T, path, q string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rs, err := db.Query(q)
	if err != nil {
		t.Fatalf("%v: %s", err, q)
	}
	defer rs.Close()
	cols, _ := rs.Columns()
	var out strings.Builder
	for rs.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rs.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for _, v := range vals {
			fmt.Fprintf(&out, "%#v|", v)
		}
		out.WriteString("\n")
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// keptQueries are the rows Upgrade keeps byte for byte, each table whole
// but the version in meta.
var keptQueries = []string{
	`SELECT * FROM meta WHERE key <> 'schema_version' ORDER BY key`,
	`SELECT name, zone, destination, tunnel_key, pending, push_attempted, push_at, push_outcome, push_detail, push_stmt_serial, push_stmt_hash, push_stmt_signed, added, name_servers, ds FROM red ORDER BY name`,
	`SELECT name, red, portal_key, certificate_key, authority, account, added, wildcard_authority, wildcard_account FROM blue ORDER BY name`,
	`SELECT * FROM history ORDER BY id`,
	`SELECT * FROM held_back ORDER BY name`,
	`SELECT * FROM blue_grant ORDER BY blue`,
	`SELECT * FROM action ORDER BY id`,
	`SELECT * FROM issued_grant ORDER BY blue, hash`,
	`SELECT * FROM issued_statement ORDER BY red, hash`,
	`SELECT * FROM check_memory ORDER BY blue`,
	`SELECT * FROM sqlite_sequence ORDER BY name`,
}

func keptRows(t *testing.T, path string) string {
	t.Helper()
	var b strings.Builder
	for _, q := range keptQueries {
		b.WriteString(q + "\n" + rowsOf(t, path, q))
	}
	return b.String()
}

// namesKept is the columns that stay of every name that stays, with the
// socket "svc" read as liveSocket: what the upgraded file must hold.
const namesKept = `SELECT name, blue, kind, mode, dest_kind,
  CASE WHEN dest_kind = 'socket' AND dest_value = 'svc' THEN '` + liveSocket + `' ELSE dest_value END,
  state, added, route_path, route_methods, route_max_body, key_max_ttl, door
  FROM name WHERE kind <> 'random' ORDER BY name`

func fileBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func versionAt(t *testing.T, path string) string {
	t.Helper()
	return rowsOf(t, path, `SELECT value FROM meta WHERE key = 'schema_version'`)
}

// Proves SPEC §6 ("Proposed for phase N"): upgrade-registry takes a registry of schema version 10 in the live shape to the final version: every gateway, machine, account address of the certificate authority, grant, statement, serial counter, history row, held-back name and recorded action is kept byte for byte, every named, wildcard and unlisted portal keeps its name, state and DNS facts, the old socket name becomes the path given, and the accounts, generations, port blocks, requests, random names and old reports are gone.
func TestUpgradeLiveShape(t *testing.T) {
	stmts, unlisted := liveShape(t)
	d, path := oldFile(t, stmts)
	before := keptRows(t, path)
	wantNames := rowsOf(t, path, namesKept)

	up, err := Upgrade(d, []SocketMapping{{Old: "svc", Path: liveSocket}})
	if err != nil {
		t.Fatal(err)
	}
	if after := keptRows(t, path); after != before {
		t.Fatalf("kept rows changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if got := rowsOf(t, path, `SELECT `+nameCols+` FROM name ORDER BY name`); got != wantNames {
		t.Fatalf("names:\nwant:\n%s\ngot:\n%s", wantNames, got)
	}
	if v := versionAt(t, path); v != "\"12\"|\n" {
		t.Fatalf("version %s", v)
	}
	var kept []string
	for _, n := range up.Kept {
		kept = append(kept, n.Name)
	}
	want := []string{"*.door.example.test", "notes.example.test", "shop.example.test", unlisted}
	if slices.Sort(want); !slices.Equal(kept, want) {
		t.Fatalf("kept %v, want %v", kept, want)
	}

	// Dropped: the tables of requests and generations, the index of
	// requests, the columns, the random name, the old reports. Added: the
	// table of credentials, empty.
	if got := rowsOf(t, path, `SELECT name FROM sqlite_master WHERE name IN ('name_generation', 'seen_request', 'dismissed_request', 'name_request', 'name_new')`); got != "" {
		t.Fatalf("left: %s", got)
	}
	cols := rowsOf(t, path, `SELECT name FROM pragma_table_info('name') ORDER BY cid`)
	if want := `"` + strings.ReplaceAll(nameCols, `, `, "\"|\n\"") + "\"|\n"; cols != want {
		t.Fatalf("columns of name:\n%s", cols)
	}
	// Dropped: the formats columns of gateways and machines.
	if got := rowsOf(t, path, `SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table' AND p.name = 'formats'`); got != "" {
		t.Fatalf("formats columns left: %s", got)
	}
	for _, q := range []string{`SELECT * FROM report`, `SELECT * FROM credential`, `SELECT * FROM name WHERE kind = 'random'`} {
		if got := rowsOf(t, path, q); got != "" {
			t.Fatalf("%s: %s", q, got)
		}
	}

	// The upgraded file opens, holds what it held, and its credentials go
	// with their portal: foreign keys are on again.
	r, _ := openDir(t, d.Path())
	b, err := r.GetBlue("jail")
	if err != nil || b.Pair.Account != liveAccount || b.WildcardAuthority != liveWildAuth || b.WildcardAccount != liveWildAccount {
		t.Fatalf("%+v %v", b, err)
	}
	n, err := r.GetName(unlisted)
	if err != nil || !n.Door || n.Kind != KindFixed || n.Socket != liveSocket || n.State != StateActive || n.Route == nil || n.KeyMaxTTL != 2592000 {
		t.Fatalf("%+v %v", n, err)
	}
	if err := r.AddCredential(credKey(t, unlisted, credID('a'))); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName(unlisted, 1800001000); err != nil {
		t.Fatal(err)
	}
	if cs, err := r.Credentials("jail"); err != nil || len(cs) != 0 {
		t.Fatalf("%+v %v", cs, err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): upgrade-registry on a registry already upgraded refuses and changes nothing.
func TestUpgradeTwiceRefused(t *testing.T) {
	stmts, _ := liveShape(t)
	d, path := oldFile(t, stmts)
	if _, err := Upgrade(d, []SocketMapping{{Old: "svc", Path: liveSocket}}); err != nil {
		t.Fatal(err)
	}
	was := fileBytes(t, path)
	if _, err := Upgrade(d, []SocketMapping{{Old: "svc", Path: liveSocket}}); !errors.Is(err, ErrUpgraded) {
		t.Fatalf("%v", err)
	}
	if _, err := Upgrade(d, nil); !errors.Is(err, ErrUpgraded) {
		t.Fatalf("%v", err)
	}
	if !bytes.Equal(fileBytes(t, path), was) {
		t.Fatal("the file changed")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): an upgrade that fails inside its transaction, after the names were copied to the new table, leaves the file byte for byte as it was, at version 10, and the upgrade then runs.
func TestUpgradeInterruptedChangesNothing(t *testing.T) {
	stmts, _ := liveShape(t)
	d, path := oldFile(t, stmts)
	was := fileBytes(t, path)
	called := 0
	upgradeFault = func() error { called++; return errors.New("interrupted") }
	t.Cleanup(func() { upgradeFault = nil })
	if _, err := Upgrade(d, []SocketMapping{{Old: "svc", Path: liveSocket}}); !errors.Is(err, ErrStorage) {
		t.Fatalf("%v", err)
	}
	if called != 1 {
		t.Fatalf("the fault was called %d times", called)
	}
	if !bytes.Equal(fileBytes(t, path), was) {
		t.Fatal("the file changed")
	}
	if _, err := os.Stat(path + "-journal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal: %v", err)
	}
	upgradeFault = nil
	if _, err := Upgrade(d, []SocketMapping{{Old: "svc", Path: liveSocket}}); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a registry of schema version 11 (version 10 with the table of credentials) is upgraded with its credentials kept byte for byte, and a socket portal that holds an absolute path needs no mapping.
func TestUpgradeFromVersion11KeepsCredentials(t *testing.T) {
	stmts, unlisted := liveShape(t)
	stmts = append(stmts,
		stmt{credentialV11, nil},
		stmt{`UPDATE meta SET value = '11' WHERE key = 'schema_version'`, nil},
		stmt{`UPDATE name SET dest_value = '/run/svc/svc.sock' WHERE dest_value = 'svc'`, nil},
		stmt{`INSERT INTO credential(id, name, kind, hash, made, expires, payload) VALUES(?, ?, 'key', ?, 1800000000, 0, 'tenant=7')`, []any{credID('1'), unlisted, hash(t)}},
		stmt{`INSERT INTO credential(id, name, kind, hash, made, expires, payload, since, uses, session, idle) VALUES(?, 'notes.example.test', 'link', ?, 1800000001, 1800086401, '', 1800000916, 3, 43200, 7200)`, []any{credID('2'), hash(t)}},
	)
	d, path := oldFile(t, stmts)
	creds := rowsOf(t, path, `SELECT * FROM credential ORDER BY id`)
	before := keptRows(t, path)
	if _, err := Upgrade(d, nil); err != nil {
		t.Fatal(err)
	}
	if got := rowsOf(t, path, `SELECT * FROM credential ORDER BY id`); got != creds || !strings.Contains(got, "tenant=7") {
		t.Fatalf("credentials:\nbefore:\n%s\nafter:\n%s", creds, got)
	}
	if after := keptRows(t, path); after != before {
		t.Fatalf("kept rows changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	r, _ := openDir(t, d.Path())
	if n, err := r.GetName(unlisted); err != nil || n.Socket != "/run/svc/svc.sock" {
		t.Fatalf("%+v %v", n, err)
	}
	// The cascade works on the upgraded file.
	if err := r.RemoveName("notes.example.test", 1800001000); err != nil {
		t.Fatal(err)
	}
	if cs, err := r.Credentials("jail"); err != nil || len(cs) != 1 || cs[0].Name != unlisted {
		t.Fatalf("%+v %v", cs, err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the upgrade refuses, and changes nothing, when a socket portal's old name has no path (listing the old names, each once, sorted), when a path given is not a plain absolute path, when an old name is given twice, when a mapping names no socket portal, and when the result would lead a public portal and one that is not public to one socket.
func TestUpgradeSocketRefusals(t *testing.T) {
	stmts, _ := liveShape(t)
	stmts = append(stmts,
		stmt{`INSERT INTO name(name, blue, kind, mode, state, generation, added, dest_kind, dest_value) VALUES('api.example.test', 'jail', 'static', 'open', 'pending', 0, 1700000800, 'socket', 'api')`, nil},
		stmt{`INSERT INTO name(name, blue, kind, mode, state, generation, added, dest_kind, dest_value) VALUES('abs.example.test', 'jail', 'static', 'open', 'pending', 0, 1700000801, 'socket', '/run/abs/abs.sock')`, nil},
		stmt{`INSERT INTO name(name, blue, kind, mode, state, generation, added, dest_kind, dest_value) VALUES('svc2.example.test', 'jail', 'static', 'link', 'pending', 0, 1700000802, 'socket', 'svc')`, nil},
		// A random name on a socket needs no mapping: it is dropped.
		stmt{`INSERT INTO name(name, blue, kind, mode, state, generation, added, dest_kind, dest_value) VALUES('rndsock.door.example.test', 'jail', 'random', 'open', 'active', 0, 1700000803, 'socket', 'rnd')`, nil},
	)
	d, path := oldFile(t, stmts)
	was := fileBytes(t, path)
	good := []SocketMapping{{"svc", "/run/svc/svc.sock"}, {"api", "/run/api/api.sock"}}
	for _, c := range []struct {
		proof    string
		m        []SocketMapping
		want     error
		unmapped []string
	}{
		// Proves SPEC §6 ("Proposed for phase N"): socket names without a path are listed, sorted, each once.
		{"none given", nil, ErrUnmapped, []string{"api", "svc"}},
		{"one given", good[:1], ErrUnmapped, []string{"api"}},
		// Proves SPEC §6 ("Proposed for phase N"): a path that is not plain is refused.
		{"relative path", []SocketMapping{{"svc", "run/svc.sock"}, good[1]}, ErrInvalid, nil},
		{"dot dot", []SocketMapping{{"svc", "/run/../svc.sock"}, good[1]}, ErrInvalid, nil},
		// Proves SPEC §6 ("Proposed for phase N"): a socket name given twice is refused.
		{"twice", append(slices.Clone(good), SocketMapping{"svc", "/run/other.sock"}), ErrInvalid, nil},
		// Proves SPEC §6 ("Proposed for phase N"): a mapping that names no socket portal is refused.
		{"no such", append(slices.Clone(good), SocketMapping{"nothing", "/run/n.sock"}), ErrInvalid, nil},
		{"random only", append(slices.Clone(good), SocketMapping{"rnd", "/run/r.sock"}), ErrInvalid, nil},
		{"already a path", append(slices.Clone(good), SocketMapping{"/run/abs/abs.sock", "/run/n.sock"}), ErrInvalid, nil},
		// Proves SPEC §6 ("Proposed for phase N"): a public portal and one that is not public cannot be led to one socket.
		{"public with key", []SocketMapping{{"svc", "/run/api/api.sock"}, good[1]}, ErrInvalid, nil},
		{"public with an absolute one", []SocketMapping{{"svc", "/run/abs/abs.sock"}, good[1]}, ErrInvalid, nil},
	} {
		up, err := Upgrade(d, c.m)
		if !errors.Is(err, c.want) || !slices.Equal(up.Unmapped, c.unmapped) || up.Kept != nil {
			t.Errorf("%s: %v %+v", c.proof, err, up)
		}
		if !bytes.Equal(fileBytes(t, path), was) {
			t.Fatalf("%s: the file changed", c.proof)
		}
	}
	// One name on two portals takes one path for both.
	if _, err := Upgrade(d, good); err != nil {
		t.Fatal(err)
	}
	if got := rowsOf(t, path, `SELECT name FROM name WHERE dest_value = '/run/svc/svc.sock' ORDER BY name`); strings.Count(got, "\n") != 2 {
		t.Fatalf("%s", got)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): the rule of an upgrade's sockets is a pure function of the registry's socket values and the mappings, with a fixed text for each refusal that repeats neither.
func TestPlanSockets(t *testing.T) {
	values := []string{"b", "a", "/run/x/x.sock", "a"}
	for _, c := range []struct {
		proof    string
		m        []SocketMapping
		paths    map[string]string
		unmapped []string
		rule     string
	}{
		{"nothing given", nil, map[string]string{}, []string{"a", "b"}, ""},
		{"all given", []SocketMapping{{"b", "/b.sock"}, {"a", "/a/a.sock"}}, map[string]string{"a": "/a/a.sock", "b": "/b.sock"}, nil, ""},
		{"one given", []SocketMapping{{"a", "/a.sock"}}, map[string]string{"a": "/a.sock"}, []string{"b"}, ""},
		{"empty path", []SocketMapping{{"a", ""}}, nil, nil, "a socket's path is a plain absolute path of at most 256 bytes"},
		{"trailing slash", []SocketMapping{{"a", "/a/"}}, nil, nil, "a socket's path is a plain absolute path of at most 256 bytes"},
		{"long", []SocketMapping{{"a", "/" + strings.Repeat("a", grant.MaxSocketPath)}}, nil, nil, "a socket's path is a plain absolute path of at most 256 bytes"},
		{"twice", []SocketMapping{{"a", "/a.sock"}, {"a", "/a.sock"}}, nil, nil, "a socket name is given a path twice"},
		{"unknown", []SocketMapping{{"c", "/c.sock"}}, nil, nil, "a socket name given a path is no socket portal's"},
		{"a path is no old name", []SocketMapping{{"/run/x/x.sock", "/y.sock"}}, nil, nil, "a socket name given a path is no socket portal's"},
	} {
		paths, unmapped, err := PlanSockets(values, c.m)
		if c.rule != "" {
			if !errors.Is(err, ErrInvalid) || !strings.HasSuffix(err.Error(), ": "+c.rule) {
				t.Errorf("%s: %v", c.proof, err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(paths, c.paths) || !slices.Equal(unmapped, c.unmapped) {
			t.Errorf("%s: %v %v %v", c.proof, paths, unmapped, err)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): Open never migrates: a registry of version 10 or 11 is refused as of the previous version and one of 1 to 9 as too old, each left byte for byte as it was; the upgrade refuses 1 to 9 as too old and any other version as unknown; a directory with no registry file has nothing to upgrade and gets none.
func TestOpenRefusesOldVersions(t *testing.T) {
	stmts, _ := liveShape(t)
	for v := 1; v <= 13; v++ {
		if v == SchemaVersion {
			continue
		}
		d, path := oldFile(t, append(slices.Clone(stmts), stmt{`UPDATE meta SET value = ? WHERE key = 'schema_version'`, []any{fmt.Sprint(v)}}))
		was := fileBytes(t, path)
		openWant, upWant := ErrSchemaTooOld, ErrSchemaTooOld
		switch {
		case v == 10 || v == 11:
			openWant, upWant = ErrSchemaOld, nil
		case v > SchemaVersion:
			openWant, upWant = ErrSchema, ErrSchema
		}
		if r, err := Open(d); !errors.Is(err, openWant) {
			if r != nil {
				_ = r.Close()
			}
			t.Errorf("version %d: Open: %v", v, err)
		}
		if !bytes.Equal(fileBytes(t, path), was) {
			t.Errorf("version %d: Open changed the file", v)
		}
		if upWant == nil {
			continue
		}
		if _, err := Upgrade(d, []SocketMapping{{"svc", liveSocket}}); !errors.Is(err, upWant) {
			t.Errorf("version %d: Upgrade: %v", v, err)
		}
		if !bytes.Equal(fileBytes(t, path), was) {
			t.Errorf("version %d: Upgrade changed the file", v)
		}
	}
	d, err := state.Open(filepath.Join(t.TempDir(), "empty"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Upgrade(d, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(d.Path(), FileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a file was made: %v", err)
	}
}

// tableShape describes every table and index of the file at path by what
// SQLite reports of it: columns (type, not null, default, key), indexes
// (unique, columns, partial), foreign keys and whether it has a rowid.
func tableShape(t *testing.T, path string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString(rowsOf(t, path, `SELECT type, name, tbl_name FROM sqlite_master WHERE name NOT LIKE 'sqlite_autoindex%' ORDER BY name`))
	for _, tb := range strings.Split(strings.TrimSpace(rowsOf(t, path, `SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)), "\n") {
		tb = strings.Trim(tb, `"|`)
		b.WriteString("table " + tb + "\n")
		b.WriteString(rowsOf(t, path, `SELECT * FROM pragma_table_xinfo('`+tb+`')`))
		b.WriteString(rowsOf(t, path, `SELECT name LIKE 'sqlite_autoindex%', "unique", origin, partial FROM pragma_index_list('`+tb+`') ORDER BY name`))
		b.WriteString(rowsOf(t, path, `SELECT * FROM pragma_foreign_key_list('`+tb+`')`))
		b.WriteString(rowsOf(t, path, `SELECT wr FROM pragma_table_list WHERE name = '`+tb+`'`))
	}
	// CHECK constraints show only in the text: the text of name and
	// credential, with the quotes a rename adds removed.
	b.WriteString(strings.ReplaceAll(rowsOf(t, path, `SELECT sql FROM sqlite_master WHERE name IN ('name', 'credential', 'credential_name') ORDER BY name`), `\"name\"`, "name"))
	return b.String()
}

// Proves SPEC §6 ("Proposed for phase N"): a fresh registry is created at the final version, and a registry upgraded from version 10 or 11 has the same tables, columns, indexes, keys and constraints as a fresh one.
func TestFreshAndUpgradedAreAlike(t *testing.T) {
	r, fresh := openDir(t, filepath.Join(t.TempDir(), "fresh"))
	_ = r.Close()
	freshPath := filepath.Join(fresh.Path(), FileName)
	if v := versionAt(t, freshPath); v != fmt.Sprintf("\"%d\"|\n", SchemaVersion) {
		t.Fatalf("fresh version %s", v)
	}
	want := tableShape(t, freshPath)
	stmts, _ := liveShape(t)
	d10, path10 := oldFile(t, stmts)
	if _, err := Upgrade(d10, []SocketMapping{{"svc", liveSocket}}); err != nil {
		t.Fatal(err)
	}
	d11, path11 := oldFile(t, []stmt{{credentialV11, nil}, {`UPDATE meta SET value = '11' WHERE key = 'schema_version'`, nil}})
	if _, err := Upgrade(d11, nil); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path10, path11} {
		if got := tableShape(t, p); got != want {
			t.Errorf("%s:\nfresh:\n%s\nupgraded:\n%s", p, want, got)
		}
	}
}
