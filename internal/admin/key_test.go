package admin

import (
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

// activeProtected adds a static name for blue with args after the name and
// --blue, publishes its records and verifies it.
func (f *fixture) activeProtected(name, blue string, args ...string) {
	f.t.Helper()
	f.must(0, append([]string{"name", "add", name, "--blue", blue}, args...)...)
	f.res.publish(name)
	f.withReg(func(r *registry.Registry) {
		b, err := r.GetBlue(blue)
		if err != nil {
			f.t.Fatal(err)
		}
		f.res.caa[name] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + b.Pair.Account + "; validationmethods=tls-alpn-01"}}
	})
	f.must(0, "name", "verify", name)
}

// pushedEntry is the entry of name in the grant red holds now.
func (f *fixture) pushedEntry(name string) grant.Entry {
	f.t.Helper()
	for _, g := range f.red.open(f.adminKey).Grants {
		for _, e := range g.Grant.Entries {
			if e.Name == name {
				return e
			}
		}
	}
	f.t.Fatalf("no entry for the name in the pushed grants")
	return grant.Entry{}
}

func keyFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.initRed(nil)
	f.addBlue("b1")
	f.rng = newPCG(3)
	return f
}

// Proves SPEC §6 ("Proposed for phase K") K-2, K-4, K-9, K-10, K-11, K-43: the new flags are accepted, and the pushed grant's entry holds the mode, the socket, the route with its methods ascending, the longest life and a key generation.
func TestNameAddKeyFlags(t *testing.T) {
	f := keyFixture(t)
	r := f.must(0, "name", "add", "k.example.test", "--blue", "b1", "--mode", "key", "--socket", "app",
		"--route", "/api/", "--methods", "POST,GET", "--max-body", "2048", "--key-max-ttl", "90d", "--account", "svc:1001")
	for _, want := range []string{
		"portal-blue key new k.example.test", "https://k.example.test/<key>/api/", "Keep that address out of logs",
		"the account svc",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("missing %q in %q", want, r.out)
		}
	}
	f.res.publish("k.example.test")
	f.withReg(func(reg *registry.Registry) {
		b, _ := reg.GetBlue("b1")
		f.res.caa["k.example.test"] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + b.Pair.Account + "; validationmethods=tls-alpn-01"}}
	})
	f.must(0, "name", "verify", "k.example.test")
	e := f.pushedEntry("k.example.test")
	if e.Mode != grant.ModeKey || e.Socket != "app" || e.Port != 0 || e.Generation != 0 || e.KeyGeneration < 1_000_000_000 ||
		e.KeyMaxTTL != 90*86400 || e.Door || e.Route == nil || e.Route.Path != "/api/" ||
		!slices.Equal(e.Route.Methods, []string{"GET", "POST"}) || e.Route.MaxBody != 2048 || e.Account == nil {
		t.Fatalf("%+v %+v", e, e.Route)
	}
	l := f.must(0, "name", "list").out
	if !strings.Contains(l, "k.example.test\tb1\tkey\tsocket app\tsvc:1001\tactive\n") {
		t.Fatalf("%q", l)
	}

	// link,key on a port, with the default body and no longest life.
	r = f.must(0, "name", "add", "lk.example.test", "--blue", "b1", "--mode", "link,key", "--port", "8082",
		"--route", "/", "--methods", "GET", "--account", "svc:1001")
	if !strings.Contains(r.out, "A link and key name") || !strings.Contains(r.out, "portal-blue link new") ||
		!strings.Contains(r.out, "portal-blue key new lk.example.test") {
		t.Fatalf("%q", r.out)
	}
	f.res.publish("lk.example.test")
	f.res.caa["lk.example.test"] = f.res.caa["k.example.test"]
	f.must(0, "name", "verify", "lk.example.test")
	e = f.pushedEntry("lk.example.test")
	if e.Mode != grant.ModeLinkKey || e.Port != 8082 || e.Generation == 0 || e.KeyGeneration == 0 || e.KeyMaxTTL != 0 ||
		e.Route == nil || e.Route.MaxBody != 1<<20 {
		t.Fatalf("%+v %+v", e, e.Route)
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-2, K-4, K-11: a mode other than the four, a port with a socket or neither, a key flag without key and a key mode without its route are usage errors.
func TestNameAddKeyUsage(t *testing.T) {
	f := keyFixture(t)
	base := []string{"name", "add", "k.example.test", "--blue", "b1", "--account", "svc:1001"}
	key := []string{"--route", "/", "--methods", "GET"}
	for _, row := range []struct {
		name string
		args []string
	}{
		{"mode spelling", append(slices.Clone(base), "--mode", "key,link", "--port", "80")},
		{"mode empty", append(slices.Clone(base), "--port", "80")},
		{"port and socket", append(append(slices.Clone(base), "--mode", "key", "--port", "80", "--socket", "app"), key...)},
		{"neither", append(append(slices.Clone(base), "--mode", "key"), key...)},
		{"key without route", append(slices.Clone(base), "--mode", "key", "--port", "80", "--methods", "GET")},
		{"key without methods", append(slices.Clone(base), "--mode", "key", "--port", "80", "--route", "/")},
		{"route without key", append(slices.Clone(base), "--mode", "link", "--port", "80", "--route", "/")},
		{"methods without key", append(slices.Clone(base), "--mode", "open", "--port", "80", "--methods", "GET")},
		{"max body without key", append(slices.Clone(base), "--mode", "link", "--port", "80", "--max-body", "5")},
		{"ttl without key", append(slices.Clone(base), "--mode", "link", "--port", "80", "--key-max-ttl", "1h")},
		{"ttl spelling", append(append(slices.Clone(base), "--mode", "key", "--port", "80", "--key-max-ttl", "soon"), key...)},
		{"door with a name", []string{"name", "add", "k.example.test", "--door", "--blue", "b1", "--mode", "open", "--port", "80"}},
		{"door without a machine", []string{"name", "add", "--door", "--mode", "open", "--port", "80"}},
	} {
		if r := f.run(row.args...); r.code != exitUsage {
			t.Errorf("%s: exit %d %q %q", row.name, r.code, r.out, r.err)
		}
	}
	// A method that is not one of the seven is refused by the registry, not a usage error.
	r := f.run(append(append(slices.Clone(base), "--mode", "key", "--port", "80", "--route", "/"), "--methods", "TRACE")...)
	if r.code != exitFail {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if l := f.must(0, "name", "list").out; l != "" {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-14, K-15, K-17, K-16: a protected name of its own needs an account, a fixed name takes none, two accounts may not share a destination, and an open name may not share one with a protected name.
func TestNameAddKeyRefusals(t *testing.T) {
	f := keyFixture(t)
	key := []string{"--route", "/", "--methods", "GET"}
	add := func(want int, args ...string) result {
		f.t.Helper()
		return f.must(want, append([]string{"name", "add"}, args...)...)
	}
	r := add(1, "n.example.test", "--blue", "b1", "--mode", "key", "--socket", "app", "--route", "/", "--methods", "GET")
	if !strings.Contains(r.err, "a name that is not open must have an account") {
		t.Fatalf("%q", r.err)
	}
	add(0, append([]string{"a.example.test", "--blue", "b1", "--mode", "key", "--socket", "app", "--account", "svc:1001"}, key...)...)
	r = add(1, append([]string{"b.example.test", "--blue", "b1", "--mode", "key", "--socket", "app", "--account", "other:1002"}, key...)...)
	if !strings.Contains(r.err, "another name of this machine with another account") {
		t.Fatalf("%q", r.err)
	}
	r = add(1, "c.example.test", "--blue", "b1", "--mode", "open", "--socket", "app")
	if !strings.Contains(r.err, "an open name and a name that is not open") {
		t.Fatalf("%q", r.err)
	}
	// Under a wildcard.
	add(0, wildName, "--blue", "b1", "--account", "svc:1001", "--random", "1", "--ports", "5000-5009")
	r = add(1, "d.apps.example.test", "--mode", "open", "--socket", "app")
	if !strings.Contains(r.err, "an open name and a name that is not open") {
		t.Fatalf("fixed open on a protected socket: %q", r.err)
	}
	add(0, append([]string{"e.apps.example.test", "--mode", "key", "--socket", "app"}, key...)...)
	r = add(1, append([]string{"f.apps.example.test", "--mode", "key", "--socket", "app", "--account", "svc:1001"}, key...)...)
	if r.err != "portalgun: "+msgFixedGiven+"\n" {
		t.Fatalf("%q", r.err)
	}
	// An approved request is held to the same rules: an open name on a protected name's port.
	add(0, "g.example.test", "--blue", "b1", "--mode", "link", "--port", "9000", "--account", "svc:1001")
	if err := checkApprove(f, "h.example.test", 9000); err == nil {
		t.Fatal("an open name on a protected name's port was added")
	}
}

// checkApprove adds an open name as `request approve` does, through addName.
func checkApprove(f *fixture, name string, port int) error {
	var err error
	f.withReg(func(r *registry.Registry) {
		err = r.AddNameWith(name, "b1", registry.NameOptions{Mode: grant.ModeOpen, Port: port, Account: &grant.Account{Name: "svc", UID: 1001}}, 10)
	})
	return err
}

// Proves SPEC §6 ("Proposed for phase K") K-54, K-55: a door's label is made by the admin, 26 random characters of the alphabet under the wildcard, printed on a line of its own, marked in the list and in the grant, and two runs give two names; a machine with no wildcard is refused.
func TestNameAddDoor(t *testing.T) {
	f := keyFixture(t)
	f.addBlue("b2")
	door := []string{"name", "add", "--door", "--blue", "b1", "--mode", "open", "--port", "8080"}
	if r := f.run(door...); r.code != exitFail || r.err != "portalgun: "+msgDoorNoWildcard+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.must(0, "name", "add", wildName, "--blue", "b1", "--account", "svc:1001", "--random", "1", "--ports", "5000-5009")
	f.publishWildcard("apps", "b1")
	f.must(0, "name", "verify", wildName)
	var got []string
	for _, args := range [][]string{door, {"name", "add", "--door", "--blue", "b1", "--mode", "link", "--port", "8081"}} {
		r := f.must(0, args...)
		var found string
		for _, line := range strings.Split(r.out, "\n") {
			if label, ok := strings.CutSuffix(line, ".apps.example.test"); ok {
				if found != "" || !names.IsRandomLabel(label, names.DoorNameLen) || len(label) != 26 {
					t.Fatalf("%q", r.out)
				}
				found = line
			}
		}
		if found == "" || !strings.Contains(r.out, "unlisted, not secret") || !strings.Contains(r.out, "red r1: accepted") {
			t.Fatalf("%q", r.out)
		}
		got = append(got, found)
	}
	if got[0] == got[1] {
		t.Fatal("two doors have one name")
	}
	e := f.pushedEntry(got[0])
	if e.Kind != grant.KindFixed || !e.Door || e.Account != nil || e.Mode != grant.ModeOpen || e.Port != 8080 {
		t.Fatalf("%+v", e)
	}
	if e := f.pushedEntry(got[1]); !e.Door || e.Mode != grant.ModeLink || e.Generation == 0 {
		t.Fatalf("%+v", e)
	}
	if l := f.must(0, "name", "list").out; !strings.Contains(l, got[0]+"\tb1\topen\tport 8080\tsvc:1001\tactive\tdoor\n") {
		t.Fatalf("%q", l)
	}
	// b2 has no wildcard.
	if r := f.run("name", "add", "--door", "--blue", "b2", "--mode", "open", "--port", "80"); r.code != exitFail {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-22: key revoke --all raises only the key generation, link revoke --all on a link,key name raises only the link generation, and each is refused for a name without that way in.
func TestKeyRevokeAll(t *testing.T) {
	f := keyFixture(t)
	f.activeProtected("lk.example.test", "b1", "--mode", "link,key", "--port", "8082", "--route", "/", "--methods", "GET", "--account", "svc:1001")
	f.activeProtected("l.example.test", "b1", "--mode", "link", "--port", "8083", "--account", "svc:1001")
	f.activeProtected("k.example.test", "b1", "--mode", "key", "--port", "8084", "--route", "/", "--methods", "GET", "--account", "svc:1001")
	f.activeName("o.example.test", "b1")
	f.clk.Advance(time.Minute)
	start := f.pushedEntry("lk.example.test")
	r := f.must(0, "key", "revoke", "--all", "lk.example.test")
	if !strings.Contains(r.out, "every key of lk.example.test ends when the machine receives the grant") {
		t.Fatalf("%q", r.out)
	}
	after := f.pushedEntry("lk.example.test")
	if after.KeyGeneration <= start.KeyGeneration || after.Generation != start.Generation {
		t.Fatalf("%d,%d -> %d,%d", start.Generation, start.KeyGeneration, after.Generation, after.KeyGeneration)
	}
	f.clk.Advance(time.Minute)
	f.must(0, "link", "revoke", "--all", "lk.example.test")
	again := f.pushedEntry("lk.example.test")
	if again.Generation <= after.Generation || again.KeyGeneration != after.KeyGeneration {
		t.Fatalf("%d,%d -> %d,%d", after.Generation, after.KeyGeneration, again.Generation, again.KeyGeneration)
	}
	f.clk.Advance(time.Minute)
	k := f.pushedEntry("k.example.test")
	f.must(0, "key", "revoke", "--all", "k.example.test")
	if f.pushedEntry("k.example.test").KeyGeneration <= k.KeyGeneration {
		t.Fatal("a key name's key generation did not rise")
	}
	before := f.red.pushedBytes()
	for _, args := range [][]string{
		{"key", "revoke", "--all", "l.example.test"},
		{"key", "revoke", "--all", "o.example.test"},
		{"link", "revoke", "--all", "k.example.test"},
	} {
		if r := f.run(args...); r.code != exitFail || r.out != "" || !strings.Contains(r.err, "has no ") {
			t.Fatalf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a refusal pushed")
	}
	for _, args := range [][]string{{"key", "revoke", "x"}, {"key", "revoke", "--all"}, {"key", "nosuch"}, {"key"}} {
		if r := f.run(args...); r.code != exitUsage {
			t.Errorf("%v: %d", args, r.code)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-14: no grant is signed while the registry holds a protected name of its own without an account, as a registry migrated from schema 6 may; the refusal names it and says what to do, and name list marks it.
func TestSigningRefusesProtectedWithoutAccount(t *testing.T) {
	f := keyFixture(t)
	f.activeName("o.example.test", "b1")
	f.activeName("m.example.test", "b1")
	db, err := sql.Open("sqlite", filepath.Join(f.dir, "registry.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE name SET mode = 'link', generation = 5 WHERE name = 'm.example.test'`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	before := f.red.pushedBytes()
	r := f.run("push")
	if r.code != exitFail || !strings.Contains(r.err, "m.example.test") || !strings.Contains(r.err, "name rm") ||
		!strings.Contains(r.err, "--account") || strings.Contains(r.err, "o.example.test") {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a grant was pushed")
	}
	if l := f.must(0, "name", "list").out; !strings.Contains(l, "m.example.test\tb1\tlink\tport 8080\t- (needs an account") {
		t.Fatalf("%q", l)
	}
	f.must(0, "name", "rm", "m.example.test")
	f.must(0, "push")
}

// Proves SPEC §6 ("Proposed for phase K") K-72, K-76: status prints a socket destination as socket and, for a name with keys, its live keys beside its links and sessions.
func TestStatusSocketAndKeys(t *testing.T) {
	w := newWorld(t)
	owner := uint32(1001)
	w.refresh("b1", func(r *grant.Report) {
		r.Served = []grant.Served{
			{Name: "a.example.test", To: grant.Destination{Kind: grant.DestSocket, Socket: "app"}, Owner: &owner},
			{Name: "b.example.test", To: grant.Destination{Kind: grant.DestPort, Port: 9090}},
		}
		r.Links = []grant.LinkCount{
			{Name: "a.example.test", Links: 2, Sessions: 1, Keys: 3},
			{Name: "l.example.test", Links: 1, Sessions: 0},
		}
	})
	r := w.run("status")
	if r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	for _, want := range []string{
		"machine b1: serves a.example.test: socket app, owner 1001\n",
		"machine b1: serves b.example.test: port 9090\n",
		"machine b1: a.example.test: links 2, sessions 1, keys 3\n",
		"machine b1: l.example.test: links 1, sessions 0\n",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("missing %q in\n%s", want, r.out)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-10: a key's longest life is a Go duration or whole days, positive and at most ten years.
func TestParseLife(t *testing.T) {
	for _, row := range []struct {
		in   string
		want int64
		ok   bool
	}{
		{"90d", 90 * 86400, true}, {"1h", 3600, true}, {"90m", 5400, true}, {"1s", 1, true},
		{"0d", 0, false}, {"0s", 0, false}, {"-1h", 0, false}, {"1500ms", 0, false}, {"3651d", 0, false},
		{"3650d", 3650 * 86400, true}, {"", 0, false}, {"d", 0, false}, {"1.5d", 0, false},
	} {
		got, err := parseLife(row.in)
		if (err == nil) != row.ok || err == nil && got != row.want {
			t.Errorf("%q: %d %v", row.in, got, err)
		}
	}
}
