package registry

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/state"
)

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
	if v := schemaVersionOf(t, d); v != "11" {
		t.Fatalf("version %s", v)
	}
	got, err := r.ListNames("blue1")
	if err != nil || len(got) != 4 {
		t.Fatalf("%+v %v", got, err)
	}
	seen := map[string]Name{}
	for _, n := range got {
		seen[n.Name] = n
	}
	u := seen[door]
	if !u.Door || u.Kind != KindFixed || u.Mode != grant.ModeKey ||
		u.Dest != (Dest{Kind: DestSocket, Value: "app"}) || u.Route == nil || u.Route.Path != "/api" || u.KeyMaxTTL != 3600 || u.State != StateActive {
		t.Fatalf("unlisted: %+v", u)
	}
	if c := seen["www.apps.example.test"]; c.Door || c.Dest.Value != "8081" {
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
	if err != nil || !reflect.DeepEqual(got, again) || schemaVersionOf(t, d) != "11" {
		t.Fatalf("second open changed rows: %v", err)
	}
}
