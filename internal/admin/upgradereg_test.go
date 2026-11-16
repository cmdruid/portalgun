package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

const upgradedSocket = "/run/example/example.sock"

// upgradeRegistry runs `upgrade-registry` with args and stdin as Run would
// once its command word is dispatched.
func (f *fixture) upgradeRegistry(stdin string, args ...string) result {
	f.t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), Env{
		Dir: f.dir, Clock: f.clk, Resolver: f.res, Transport: f.tr, SSH: f.ssh,
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb,
		Signer: f.signer, TPM: f.tpm, Rand: f.rng,
	}, parseUpgradeRegistry(args))
	return result{code, out.String(), errb.String()}
}

// toSchema10 rewrites the admin's registry file as a file of schema
// version 10, made from the old schema's text (the registry's
// testdata/schema10.sql): every row of every table the two schemas share,
// in the columns they share, a name's generation 0; then the statements
// given run on it.
func (f *fixture) toSchema10(stmts ...string) {
	f.t.Helper()
	path := filepath.Join(f.dir, registry.FileName)
	ddl, err := os.ReadFile(filepath.Join("..", "registry", "testdata", "schema10.sql"))
	if err != nil {
		f.t.Fatal(err)
	}
	old := path + ".v10"
	db, err := sql.Open("sqlite", old)
	if err != nil {
		f.t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	exec := func(q string, args ...any) {
		f.t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			f.t.Fatalf("%v: %s", err, q)
		}
	}
	exec(string(ddl))
	exec(`ATTACH DATABASE ? AS cur`, path)
	columns := func(schema, table string) map[string]bool {
		out := map[string]bool{}
		rs, err := db.Query(`SELECT name FROM pragma_table_info(?, ?)`, table, schema)
		if err != nil {
			f.t.Fatal(err)
		}
		defer rs.Close()
		for rs.Next() {
			var c string
			if err := rs.Scan(&c); err != nil {
				f.t.Fatal(err)
			}
			out[c] = true
		}
		return out
	}
	for _, table := range []string{"meta", "red", "blue", "name", "history", "held_back", "blue_grant", "action",
		"issued_grant", "issued_statement", "report", "check_memory"} {
		var shared []string
		for c := range columns("main", table) {
			if columns("cur", table)[c] {
				shared = append(shared, c)
			}
		}
		cols := strings.Join(shared, ", ")
		if table == "name" {
			exec(`INSERT INTO main.name(` + cols + `, generation) SELECT ` + cols + `, 0 FROM cur.name`)
			continue
		}
		exec(`INSERT INTO main.` + table + `(` + cols + `) SELECT ` + cols + ` FROM cur.` + table)
	}
	exec(`UPDATE main.meta SET value = '10' WHERE key = 'schema_version'`)
	exec(`DETACH DATABASE cur`)
	for _, q := range stmts {
		exec(q)
	}
	if err := db.Close(); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Rename(old, path); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) registryBytes() []byte {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, registry.FileName))
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func (f *fixture) lastSerial() int64 {
	f.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(f.dir, registry.FileName))
	if err != nil {
		f.t.Fatal(err)
	}
	defer db.Close()
	var v string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'last_serial'`).Scan(&v); err != nil {
		f.t.Fatal(err)
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

// liveSchema10 is an admin directory whose registry is of schema version
// 10 in the live shape: gateway r1, pushed; machine b1 with a wildcard
// issuer account, an active wildcard *.apps.example.test with an account
// and a port block, an unlisted key portal under it on the old socket name
// "svc" with an account, a key generation and the request it came from, a
// public portal on port 8080, a link portal on port 8081 with an account, a
// random name, and rows of requests and generations. It returns the
// unlisted portal's name.
func liveSchema10(t *testing.T) (*fixture, string) {
	t.Helper()
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.must(0, "machine", "issuer-account", "b1", f.accountLine("b1", wildAuthority, wildAcct1))
	label, err := names.RandomLabel(rand.Reader, names.DoorNameLen)
	if err != nil {
		t.Fatal(err)
	}
	unlisted := label + ".apps.example.test"
	random, err := names.RandomLabel(rand.Reader, names.DoorNameLen)
	if err != nil {
		t.Fatal(err)
	}
	f.toSchema10(
		`INSERT INTO name(name, blue, kind, mode, account_name, account_uid, state, generation, added, dest_kind, dest_value, block_first, block_last)
			VALUES('`+wildName+`', 'b1', 'wildcard', 'open', 'svc', 1001, 'active', 0, 1700000300, 'none', '', 20000, 20009)`,
		`INSERT INTO name(name, blue, kind, mode, account_name, account_uid, state, generation, added, dest_kind, dest_value, route_path, route_methods, route_max_body, key_max_ttl, door, key_generation, request_id)
			VALUES('`+unlisted+`', 'b1', 'fixed', 'key', 'svc', 1001, 'active', 0, 1700000400, 'socket', 'svc', '/api/', 'GET,POST', 1048576, 2592000, 1, 5, 'req-0001')`,
		`INSERT INTO name(name, blue, kind, mode, state, generation, added, dest_kind, dest_value) VALUES('shop.example.test', 'b1', 'static', 'open', 'active', 0, 1700000500, 'port', '8080')`,
		`INSERT INTO name(name, blue, kind, mode, account_name, account_uid, state, generation, added, dest_kind, dest_value)
			VALUES('notes.example.test', 'b1', 'static', 'link', 'alice', 1002, 'active', 4, 1700000600, 'port', '8081')`,
		`INSERT INTO name(name, blue, kind, mode, account_name, account_uid, state, generation, added, dest_kind, dest_value)
			VALUES('`+random+`.apps.example.test', 'b1', 'random', 'open', 'svc', 1001, 'active', 0, 1700000700, 'port', '20001')`,
		`INSERT INTO name_generation(name, highest, highest_key) VALUES('notes.example.test', 4, 0)`,
		`INSERT INTO seen_request(blue, id, hash, listed, at, approved) VALUES('b1', 'req-0001', 'h', 1, 1700000390, 1)`,
		`INSERT INTO dismissed_request(blue, id, at) VALUES('b1', 'req-0002', 1700000391)`,
	)
	return f, unlisted
}

// Proves SPEC §6 ("Proposed for phase N"): every command but upgrade-registry refuses a registry of the previous version, naming upgrade-registry, and changes nothing.
func TestCommandsRefuseTheOldRegistry(t *testing.T) {
	f, unlisted := liveSchema10(t)
	was := f.registryBytes()
	for _, args := range [][]string{
		{"list"},
		{"push"},
		{"open", "--on", "b1", "--to", "port:9000", "--access", "public", "--name", "web"},
		{"key", "new", unlisted},
		{"machine", "list"},
	} {
		r := f.run(args...)
		if r.code != exitFail || r.err != "portalgun: "+msgSchemaOld+"\n" || r.out != "" {
			t.Errorf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
	if !bytes.Equal(f.registryBytes(), was) {
		t.Fatal("the registry changed")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a registry older than version 10 is refused by every command, upgrade-registry included, as too old to upgrade in one step.
func TestCommandsRefuseATooOldRegistry(t *testing.T) {
	f, _ := liveSchema10(t)
	db, err := sql.Open("sqlite", filepath.Join(f.dir, registry.FileName))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE meta SET value = '9' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	was := f.registryBytes()
	if r := f.run("list"); r.code != exitFail || r.err != "portalgun: "+msgSchemaTooOld+"\n" {
		t.Errorf("list: %d %q", r.code, r.err)
	}
	if r := f.upgradeRegistry("", "--socket", "svc="+upgradedSocket, "--yes"); r.code != exitFail || r.err != "portalgun: "+msgSchemaTooOld+"\n" {
		t.Errorf("upgrade-registry: %d %q", r.code, r.err)
	}
	if !bytes.Equal(f.registryBytes(), was) {
		t.Fatal("the registry changed")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): upgrade-registry says first to copy the admin directory, runs only with --yes or the answer y, refuses whole while a socket portal's old name has no path (naming the old names), takes a registry of version 10 in the live shape to the final version with every portal kept under its name and the unlisted one on the path given, refuses a second run, and the upgraded registry then signs: the push is accepted with serials above the old counter, and the grant carries the unlisted portal on its path and the wildcard's issuer account unchanged.
func TestUpgradeRegistryThenPush(t *testing.T) {
	f, unlisted := liveSchema10(t)
	serial := f.lastSerial()
	was := f.registryBytes()

	r := f.upgradeRegistry("n\n", "--socket", "svc="+upgradedSocket)
	if r.code != exitFail || !strings.HasPrefix(r.out, msgUpgradeCopy+"\n"+msgUpgradeAsk+"\n") || r.err != "portalgun: "+msgUpgradeNotAsked+"\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if r := f.upgradeRegistry("", "--socket", "svc="+upgradedSocket); r.code != exitFail || r.err != "portalgun: "+msgUpgradeNotAsked+"\n" {
		t.Fatalf("no answer: %d %q", r.code, r.err)
	}
	if r := f.upgradeRegistry("", "--yes"); r.code != exitFail || r.err != "portalgun: "+msgUpgradeNeed+"svc\n" || r.out != msgUpgradeCopy+"\n" {
		t.Fatalf("no mapping: %d %q %q", r.code, r.out, r.err)
	}
	for _, bad := range [][]string{{"--socket", "svc"}, {"--socket", "=/run/a.sock"}, {"--socket", "svc="}, {"extra"}} {
		if r := f.upgradeRegistry("", append(bad, "--yes")...); r.code != exitUsage {
			t.Fatalf("%v: %d %q", bad, r.code, r.err)
		}
	}
	for _, bad := range [][]string{
		{"--socket", "svc=run/a.sock"},
		{"--socket", "svc=" + upgradedSocket, "--socket", "svc=/run/b.sock"},
		{"--socket", "svc=" + upgradedSocket, "--socket", "nothing=/run/b.sock"},
	} {
		if r := f.upgradeRegistry("", append(bad, "--yes")...); r.code != exitFail || !strings.HasPrefix(r.err, "portalgun: refused: ") {
			t.Fatalf("%v: %d %q", bad, r.code, r.err)
		}
	}
	if !bytes.Equal(f.registryBytes(), was) {
		t.Fatal("a refusal changed the registry")
	}

	r = f.upgradeRegistry("y\n", "--socket", "svc="+upgradedSocket)
	if r.code != exitOK {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	kept := []string{
		"kept " + wildName + " b1 wildcard",
		"kept notes.example.test b1 port:8081",
		"kept shop.example.test b1 port:8080",
		"kept " + unlisted + " b1 " + upgradedSocket,
	}
	slices.Sort(kept)
	want := msgUpgradeCopy + "\n" + msgUpgradeAsk + "\n" + strings.Join(kept, "\n") + "\nthe registry is upgraded\n"
	if r.out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", r.out, want)
	}
	if r := f.upgradeRegistry("", "--socket", "svc="+upgradedSocket, "--yes"); r.code != exitFail || r.err != "portalgun: "+msgUpgradeDone+"\n" {
		t.Fatalf("again: %d %q", r.code, r.err)
	}

	f.must(exitOK, "push")
	g := f.pushedGrant("b1")
	if g.Serial <= serial || g.Wildcard != "apps" || g.WildcardIssuer != wildAcct1 || g.Validate() != nil {
		t.Fatalf("serial %d after %d: %+v %v", g.Serial, serial, g, g.Validate())
	}
	found := false
	for _, e := range g.Entries {
		if e.Name == unlisted {
			found = e.Unlisted && e.Socket == upgradedSocket && e.Route != nil && e.Route.Path == "/api/"
		}
	}
	if !found || len(g.Entries) != 3 {
		t.Fatalf("%+v", g.Entries)
	}
	f.withReg(func(reg *registry.Registry) {
		b, err := reg.GetBlue("b1")
		if err != nil || b.WildcardAuthority != wildAuthority || b.WildcardAccount != wildAcct1 {
			t.Fatalf("%+v %v", b, err)
		}
		acts, err := reg.Actions(10)
		if err != nil || len(acts) == 0 || !strings.Contains(acts[len(acts)-1].Text+acts[0].Text, "upgrade-registry") {
			t.Fatalf("%+v %v", acts, err)
		}
	})
}
