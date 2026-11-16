package registry

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/state"
)

// credID is a credential identifier made of one hex digit repeated.
func credID(d byte) string { return strings.Repeat(string(d), 32) }

func credKey(t *testing.T, name string, id string) Credential {
	return Credential{ID: id, Name: name, Kind: CredentialKey, Hash: hash(t), Made: 100}
}

func credLink(t *testing.T, name string, id string) Credential {
	return Credential{ID: id, Name: name, Kind: CredentialLink, Hash: hash(t), Made: 100, Expires: 200, Uses: 1, Session: 60, Idle: 60}
}

// credReg is a registry with one red, two machines and, on blue1, active
// portals k.example.test (key), l.example.test (link), lk.example.test
// (link,key) and o.example.test (open), and a pending key portal
// p.example.test.
func credReg(t *testing.T) *Registry {
	t.Helper()
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	route := &grant.Route{Path: "/", Methods: []string{"GET"}}
	for i, o := range []struct {
		name string
		opts NameOptions
	}{
		{"k.example.test", NameOptions{Mode: grant.ModeKey, Route: route, Account: &wAcct}},
		{"l.example.test", NameOptions{Mode: grant.ModeLink, Account: &wAcct}},
		{"lk.example.test", NameOptions{Mode: grant.ModeLinkKey, Route: route, Account: &wAcct}},
		{"o.example.test", NameOptions{Mode: grant.ModeOpen}},
		{"p.example.test", NameOptions{Mode: grant.ModeKey, Route: route, Account: &wAcct}},
	} {
		o.opts.Port = 8080 + i
		if o.opts.Mode == grant.ModeOpen {
			o.opts.Port = 9090
		}
		if err := r.AddNameWith(o.name, "blue1", o.opts, 10); err != nil {
			t.Fatalf("%s: %v", o.name, err)
		}
		if o.name != "p.example.test" {
			if err := r.ActivateName(o.name, 11); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := r.AddNameWith("m.example.test", "blue2", NameOptions{Mode: grant.ModeLink, Port: 7000, Account: &wAcct}, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName("m.example.test", 11); err != nil {
		t.Fatal(err)
	}
	return r
}

// Proves SPEC §6 ("Proposed for phase N"): a credential's own values are checked before it is kept: an identifier of 32 lower-case hex digits, a hash of 32 bytes, a time made, a payload of the rule, a key's expiry of 0 or after it was made, and a link's expiry after it was made and at most seven days after, 1 to 10 uses, a session of up to seven days, an idle time up to the session and no since yet.
func TestCheckCredential(t *testing.T) {
	good := func(k CredentialKind) Credential {
		c := Credential{ID: credID('a'), Name: "k.example.test", Kind: k, Hash: hash(t), Made: 100}
		if k == CredentialLink {
			c.Expires, c.Uses, c.Session, c.Idle = 100+grant.CredentialWindow, grant.MaxLinkUses, grant.MaxLinkSession, grant.MaxLinkSession
		}
		return c
	}
	for _, c := range []struct {
		what string
		mut  func(c *Credential)
		kind CredentialKind
		ok   bool
	}{
		{"a good key", func(*Credential) {}, CredentialKey, true},
		{"a good link at every bound", func(*Credential) {}, CredentialLink, true},
		{"a key that expires", func(c *Credential) { c.Expires = 101 }, CredentialKey, true},
		{"a payload of 128 bytes", func(c *Credential) { c.Payload = strings.Repeat("p", 128) }, CredentialKey, true},
		{"an identifier of 31 digits", func(c *Credential) { c.ID = c.ID[1:] }, CredentialKey, false},
		{"an identifier in upper case", func(c *Credential) { c.ID = strings.ToUpper(credID('a')) }, CredentialKey, false},
		{"a hash of 31 bytes", func(c *Credential) { c.Hash = c.Hash[:42] }, CredentialKey, false},
		{"a hash that is not base64url", func(c *Credential) { c.Hash = strings.Repeat("+", 43) }, CredentialKey, false},
		{"no time made", func(c *Credential) { c.Made = 0 }, CredentialKey, false},
		{"a payload of 129 bytes", func(c *Credential) { c.Payload = strings.Repeat("p", 129) }, CredentialKey, false},
		{"a payload ending with a space", func(c *Credential) { c.Payload = "p " }, CredentialLink, false},
		{"a payload with a control byte", func(c *Credential) { c.Payload = "p\n" }, CredentialLink, false},
		{"a key that expires when made", func(c *Credential) { c.Expires = 100 }, CredentialKey, false},
		{"a key with uses", func(c *Credential) { c.Uses = 1 }, CredentialKey, false},
		{"a key with a since", func(c *Credential) { c.Since = 1 }, CredentialKey, false},
		{"a link past the window", func(c *Credential) { c.Expires++ }, CredentialLink, false},
		{"a link that expires when made", func(c *Credential) { c.Expires = 100 }, CredentialLink, false},
		{"a link of 11 uses", func(c *Credential) { c.Uses = 11 }, CredentialLink, false},
		{"a link of no uses", func(c *Credential) { c.Uses = 0 }, CredentialLink, false},
		{"a session too long", func(c *Credential) { c.Session++; c.Idle = 1 }, CredentialLink, false},
		{"an idle longer than the session", func(c *Credential) { c.Session = 60; c.Idle = 61 }, CredentialLink, false},
		{"a link with a since", func(c *Credential) { c.Since = 1 }, CredentialLink, false},
		{"another kind", func(c *Credential) { c.Kind = "token" }, CredentialKey, false},
	} {
		v := good(c.kind)
		c.mut(&v)
		err := CheckCredential(v)
		if c.ok != (err == nil) || err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", c.what, err)
		}
		if err != nil && (strings.Contains(err.Error(), v.ID) || strings.Contains(err.Error(), v.Hash)) {
			t.Errorf("%s: the error repeats the input", c.what)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a credential is kept only for an active portal whose access has its kind, while the portal holds fewer than 16 of that kind and the machine fewer than 300 in all, and with an identifier and a hash that are new; each refusal changes nothing, and a credential kept makes the gateway pending.
func TestAddCredentialRules(t *testing.T) {
	r := credReg(t)
	clearPending(t, r, "red1")
	for _, c := range []struct {
		what string
		c    Credential
		want error
	}{
		{"no such portal", credKey(t, "nosuch.example.test", credID('1')), ErrNotFound},
		{"a key of a link portal", credKey(t, "l.example.test", credID('1')), ErrInvalid},
		{"a link of a key portal", credLink(t, "k.example.test", credID('1')), ErrInvalid},
		{"a key of an open portal", credKey(t, "o.example.test", credID('1')), ErrInvalid},
		{"a pending portal", credKey(t, "p.example.test", credID('1')), ErrInvalid},
	} {
		if err := r.AddCredential(c.c); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	if pending(t, r, "red1") {
		t.Fatal("a refusal made the gateway pending")
	}
	first := credKey(t, "lk.example.test", credID('1'))
	if err := r.AddCredential(first); err != nil {
		t.Fatal(err)
	}
	if !pending(t, r, "red1") {
		t.Fatal("a new key did not make the gateway pending")
	}
	if err := r.AddCredential(credLink(t, "lk.example.test", credID('2'))); err != nil {
		t.Fatal(err)
	}
	again := credKey(t, "k.example.test", credID('1'))
	if err := r.AddCredential(again); !errors.Is(err, ErrExists) {
		t.Fatalf("the same identifier: %v", err)
	}
	again = credKey(t, "k.example.test", credID('3'))
	again.Hash = first.Hash
	if err := r.AddCredential(again); !errors.Is(err, ErrExists) {
		t.Fatalf("the same hash: %v", err)
	}
	// Sixteen keys of one portal, then no more; a link of the same portal is
	// still taken.
	for i := 0; i < grant.MaxKeysPerPortal; i++ {
		if err := r.AddCredential(credKey(t, "k.example.test", fmt.Sprintf("%032x", 0x1000+i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.AddCredential(credKey(t, "k.example.test", fmt.Sprintf("%032x", 0x2000))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "16 keys") {
		t.Fatalf("a 17th key: %v", err)
	}
	for i := 0; i < grant.MaxLinksPerPortal; i++ {
		if err := r.AddCredential(credLink(t, "l.example.test", fmt.Sprintf("%032x", 0x3000+i))); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.AddCredential(credLink(t, "l.example.test", fmt.Sprintf("%032x", 0x4000))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "16 links") {
		t.Fatalf("a 17th link: %v", err)
	}
	cs, err := r.Credentials("blue1")
	if err != nil || len(cs) != 34 {
		t.Fatalf("%d %v", len(cs), err)
	}
	// Ascending by portal, then kind, then identifier.
	for i := 1; i < len(cs); i++ {
		a, b := cs[i-1], cs[i]
		if a.Name > b.Name || a.Name == b.Name && (a.Kind > b.Kind || a.Kind == b.Kind && a.ID >= b.ID) {
			t.Fatalf("out of order: %+v then %+v", a, b)
		}
	}
	if got, err := r.PortalCredentials("lk.example.test", CredentialKey); err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], first) {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := r.Credentials("nosuch"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a machine's portals hold at most 300 keys and links together; the 301st is refused, and a credential of another machine is still taken.
func TestCredentialPool(t *testing.T) {
	r := newReg(t)
	addRed(t, r, "red1", "example.test")
	addBlue(t, r, "blue1", "red1")
	addBlue(t, r, "blue2", "red1")
	route := &grant.Route{Path: "/", Methods: []string{"GET"}}
	for i := 0; i < 19; i++ {
		name := fmt.Sprintf("k%d.example.test", i)
		if err := r.AddNameWith(name, "blue1", NameOptions{Mode: grant.ModeKey, Port: 8000 + i, Route: route, Account: &wAcct}, 10); err != nil {
			t.Fatal(err)
		}
		if err := r.ActivateName(name, 11); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.AddNameWith("m.example.test", "blue2", NameOptions{Mode: grant.ModeKey, Port: 7000, Route: route, Account: &wAcct}, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.ActivateName("m.example.test", 11); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < grant.MaxCredentials; i++ {
		if err := r.AddCredential(credKey(t, fmt.Sprintf("k%d.example.test", i/16), fmt.Sprintf("%032x", i))); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if err := r.AddCredential(credKey(t, "k18.example.test", fmt.Sprintf("%032x", 1000))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "300") {
		t.Fatalf("the 301st: %v", err)
	}
	if err := r.AddCredential(credKey(t, "m.example.test", fmt.Sprintf("%032x", 1001))); err != nil {
		t.Fatalf("another machine's: %v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a portal's credentials go with it: when it is closed, when its wildcard is, and when its machine is removed; another portal's stay.
func TestCredentialsGoWithTheirPortal(t *testing.T) {
	r := credReg(t)
	for _, c := range []Credential{credKey(t, "k.example.test", credID('1')), credLink(t, "l.example.test", credID('2')), credLink(t, "m.example.test", credID('3'))} {
		if err := r.AddCredential(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.RemoveName("k.example.test", 20); err != nil {
		t.Fatal(err)
	}
	if cs, _ := r.Credentials("blue1"); len(cs) != 1 || cs[0].ID != credID('2') {
		t.Fatalf("%+v", cs)
	}
	if err := r.RemoveBlue("blue1", 21); err != nil {
		t.Fatal(err)
	}
	if cs, _ := r.Credentials("blue2"); len(cs) != 1 || cs[0].ID != credID('3') {
		t.Fatalf("%+v", cs)
	}
	// Under a wildcard: removing the wildcard removes the portal and its keys.
	w := wildReg(t)
	if err := w.AddWildcard(wName, "blue1", &wAcct, 10); err != nil {
		t.Fatal(err)
	}
	if err := w.ActivateName(wName, 11); err != nil {
		t.Fatal(err)
	}
	if err := w.AddFixedWith("x.apps.example.test", NameOptions{Mode: grant.ModeKey, Port: 8000, Route: &grant.Route{Path: "/", Methods: []string{"GET"}}}, 12); err != nil {
		t.Fatal(err)
	}
	if err := w.AddCredential(credKey(t, "x.apps.example.test", credID('4'))); err != nil {
		t.Fatal(err)
	}
	if err := w.RemoveName(wName, 13); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := w.do(false, func(tx *tx) error { return tx.row(`SELECT count(*) FROM credential`).Scan(&n) }); err != nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): RemoveCredentials removes the credentials named, or every one of a kind; an identifier that is not one of the portal's of that kind removes nothing; removing makes the gateway pending.
func TestRemoveCredentials(t *testing.T) {
	r := credReg(t)
	for _, c := range []Credential{credKey(t, "lk.example.test", credID('1')), credKey(t, "lk.example.test", credID('2')), credLink(t, "lk.example.test", credID('3'))} {
		if err := r.AddCredential(c); err != nil {
			t.Fatal(err)
		}
	}
	clearPending(t, r, "red1")
	for _, ids := range [][]string{{credID('3')}, {credID('1'), credID('9')}} {
		if _, err := r.RemoveCredentials("lk.example.test", CredentialKey, ids); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%v: %v", ids, err)
		}
	}
	if cs, _ := r.Credentials("blue1"); len(cs) != 3 || pending(t, r, "red1") {
		t.Fatalf("a refusal removed: %+v", cs)
	}
	if n, err := r.RemoveCredentials("lk.example.test", CredentialKey, []string{credID('2')}); err != nil || n != 1 || !pending(t, r, "red1") {
		t.Fatalf("%d %v", n, err)
	}
	clearPending(t, r, "red1")
	if n, err := r.RemoveCredentials("lk.example.test", CredentialLink, nil); err != nil || n != 1 || !pending(t, r, "red1") {
		t.Fatalf("%d %v", n, err)
	}
	if cs, _ := r.Credentials("blue1"); len(cs) != 1 || cs[0].ID != credID('1') {
		t.Fatalf("%+v", cs)
	}
	if _, err := r.RemoveCredentials("nosuch.example.test", CredentialKey, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): recording a signed grant gives each link it lists that has no since, or one above the grant's serial, the grant's serial as its since, keeps a since already at or below it, and deletes what the signing pruned; another machine's credentials are not touched.
func TestRecordIssuedSettlesCredentials(t *testing.T) {
	r := credReg(t)
	for _, c := range []Credential{credLink(t, "l.example.test", credID('1')), credLink(t, "l.example.test", credID('2')),
		credLink(t, "l.example.test", credID('3')), credKey(t, "k.example.test", credID('4')), credLink(t, "m.example.test", credID('5'))} {
		if err := r.AddCredential(c); err != nil {
			t.Fatal(err)
		}
	}
	record := func(serial int64, links, pruned []string) {
		t.Helper()
		g := IssuedGrant{Blue: "blue1", Issued: iss(t, serial, 100, 1000), Links: links, Pruned: pruned}
		if err := r.RecordIssued("red1", 100, iss(t, serial, 100, 1000), []IssuedGrant{g}); err != nil {
			t.Fatal(err)
		}
	}
	since := func(blue string) map[string]int64 {
		out := map[string]int64{}
		cs, err := r.Credentials(blue)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cs {
			out[c.ID] = c.Since
		}
		return out
	}
	record(50, []string{credID('1'), credID('2'), credID('4'), credID('5')}, nil)
	if got := since("blue1"); got[credID('1')] != 50 || got[credID('2')] != 50 || got[credID('3')] != 0 || got[credID('4')] != 0 {
		t.Fatalf("%v", got)
	}
	if got := since("blue2"); got[credID('5')] != 0 {
		t.Fatalf("another machine's link: %v", got)
	}
	record(60, []string{credID('1'), credID('3')}, []string{credID('2'), credID('5')})
	if got := since("blue1"); got[credID('1')] != 50 || got[credID('3')] != 60 || len(got) != 3 {
		t.Fatalf("%v", got)
	}
	if got := since("blue2"); len(got) != 1 {
		t.Fatalf("another machine's link pruned: %v", got)
	}
	// After the clock is reset, a lower serial lowers since.
	record(40, []string{credID('1'), credID('3')}, nil)
	if got := since("blue1"); got[credID('1')] != 40 || got[credID('3')] != 40 {
		t.Fatalf("%v", got)
	}
}

// dumpTables returns every row of every table of the file at path, except
// those of the credential table, and the schema text of everything but it.
func dumpTables(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var out strings.Builder
	rows, err := db.Query(`SELECT name, sql FROM sqlite_master WHERE name NOT LIKE 'credential%' AND sql IS NOT NULL ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n, s string
		if err := rows.Scan(&n, &s); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "%s: %s\n", n, s)
		if strings.HasPrefix(s, "CREATE TABLE") {
			tables = append(tables, n)
		}
	}
	rows.Close()
	for _, tb := range tables {
		rs, err := db.Query(`SELECT * FROM "` + tb + `" ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rs.Columns()
		for rs.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rs.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "%s %v\n", tb, vals)
		}
		rs.Close()
	}
	return out.String()
}

// Proves SPEC §6 ("Proposed for phase N"): a registry of schema version 10, in the shape of a live one, opens at version 11 with an empty table of credentials and nothing else changed, row for row; opening it again changes nothing; a credential can then be kept for its portals.
func TestMigrationFromVersion10To11(t *testing.T) {
	d, err := state.Open(filepath.Join(t.TempDir(), "admin"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(d.Path(), FileName)
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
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
		{migrateV9toV10, nil},
		{`INSERT INTO meta(key, value) VALUES('schema_version','10'), ('last_serial','1800000500'), ('newest_signed','1800000500')`, nil},
		{`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending, added) VALUES('red1','example.test','push@red.example.test',?,'1,2',0,90)`, []any{edKey(t)}},
		{`INSERT INTO blue(name, red, portal_key, certificate_key, authority, account, formats, added, wildcard_authority, wildcard_account) VALUES('blue1','red1',?,?,?,?,'1,2',91,?,?)`,
			[]any{p.PortalKey, p.CertificateKey, p.Authority, p.Account, wcAuthority, wcAccount}},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added) VALUES('*.apps.example.test','blue1','wildcard','open','none','','svc',991,'active',0,100)`, nil},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added, route_path, route_methods, route_max_body, key_max_ttl, door, key_generation) VALUES(?,'blue1','fixed','key','socket','/run/app/app.sock','svc',991,'active',0,101,'/api','GET,POST',4096,3600,1,7)`, []any{door}},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added) VALUES('a.example.test','blue1','static','link','port','8080','svc',991,'active',3,102)`, nil},
		{`INSERT INTO name(name, blue, kind, mode, dest_kind, dest_value, state, generation, added) VALUES('b.example.test','blue1','static','open','port','8081','active',0,103)`, nil},
		{`INSERT INTO history(name, blue, portal_key, certificate_key, account, from_time) VALUES('a.example.test','blue1',?,?,?,102)`, []any{p.PortalKey, p.CertificateKey, p.Account}},
		{`INSERT INTO name_generation(name, highest, highest_key) VALUES('a.example.test', 3, 0)`, nil},
		{`INSERT INTO seen_request(blue, id, hash, listed, at, approved) VALUES('blue1', ?, 'h', 1, 104, 1)`, []any{credID('e')}},
		{`INSERT INTO action(at, text) VALUES(105, 'open a.example.test on blue1')`, nil},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	before := dumpTables(t, path)
	r, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	if v := schemaVersionOf(t, d); v != "11" {
		t.Fatalf("version %s", v)
	}
	_ = r.Close()
	after := dumpTables(t, path)
	if want := strings.Replace(before, "meta [schema_version 10]", "meta [schema_version 11]", 1); after != want {
		t.Fatalf("the migration changed more than the version:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	r, err = Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if again := dumpTables(t, path); again != after {
		t.Fatal("opening again changed the file")
	}
	if cs, err := r.Credentials("blue1"); err != nil || len(cs) != 0 {
		t.Fatalf("%+v %v", cs, err)
	}
	if err := r.AddCredential(credKey(t, door, credID('1'))); err != nil {
		t.Fatal(err)
	}
	if err := r.AddCredential(credLink(t, "a.example.test", credID('2'))); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveName("a.example.test", 200); err != nil {
		t.Fatal(err)
	}
	if cs, err := r.Credentials("blue1"); err != nil || len(cs) != 1 || cs[0].Name != door {
		t.Fatalf("%+v %v", cs, err)
	}
}
