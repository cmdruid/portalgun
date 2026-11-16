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
	f.must(0, append([]string{"open", "--on", blue, "--name", strings.TrimSuffix(name, "."+testZone)}, args...)...)
	f.res.publish(name)
	f.withReg(func(r *registry.Registry) {
		b, err := r.GetBlue(blue)
		if err != nil {
			f.t.Fatal(err)
		}
		f.res.caa[name] = []CAARecord{{Tag: "issue", Value: testAuthority + "; accounturi=" + b.Pair.Account + "; validationmethods=tls-alpn-01"}}
	})
	f.must(0, "verify", name)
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
	r := f.must(0, "open", "--on", "b1", "--to", "socket:/run/app/app.sock", "--access", "key", "--name", "k", "--route", "POST,GET:/api/", "--max-body", "2048", "--key-max-ttl", "90d", "--account", "svc:1001")
	for _, want := range []string{
		"portal-blue key new k.example.test", "https://k.example.test/<key>/api/", "Keep that address out of logs",
		"only with a key. The account svc makes one with",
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
	f.must(0, "verify", "k.example.test")
	e := f.pushedEntry("k.example.test")
	if e.Mode != grant.ModeKey || e.Socket != "/run/app/app.sock" || e.Port != 0 || e.Generation != 0 || e.KeyGeneration < 1_000_000_000 ||
		e.KeyMaxTTL != 90*86400 || e.Door || e.Route == nil || e.Route.Path != "/api/" ||
		!slices.Equal(e.Route.Methods, []string{"GET", "POST"}) || e.Route.MaxBody != 2048 || e.Account == nil {
		t.Fatalf("%+v %+v", e, e.Route)
	}
	l := f.must(0, "list").out
	if !strings.Contains(l, "k.example.test\tb1\tkey\tsocket /run/app/app.sock\tsvc:1001\tactive\n") {
		t.Fatalf("%q", l)
	}

	// link,key on a port, with the default body and no longest life.
	r = f.must(0, "open", "--on", "b1", "--to", "port:8082", "--access", "link+key", "--name", "lk", "--route", "GET:/", "--account", "svc:1001")
	if !strings.Contains(r.out, "Link+key access") || !strings.Contains(r.out, "portal-blue link new") ||
		!strings.Contains(r.out, "portal-blue key new lk.example.test") {
		t.Fatalf("%q", r.out)
	}
	f.res.publish("lk.example.test")
	f.res.caa["lk.example.test"] = f.res.caa["k.example.test"]
	f.must(0, "verify", "lk.example.test")
	e = f.pushedEntry("lk.example.test")
	if e.Mode != grant.ModeLinkKey || e.Port != 8082 || e.Generation == 0 || e.KeyGeneration == 0 || e.KeyMaxTTL != 0 ||
		e.Route == nil || e.Route.MaxBody != 1<<20 {
		t.Fatalf("%+v %+v", e, e.Route)
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-2, K-4, K-11: an access other than the four, a destination that is neither a port nor a socket, a key flag without key and an access that has key without its route are usage errors.
// Proves SPEC §9 ("Proposed for phase L"): --access takes public, link, key and link+key and nothing else: open and link,key are unknown (L-7).
// Proves SPEC §9 ("Proposed for phase L"): anything but port:<n> or socket:<name> after --to is refused (L-5).
// Proves SPEC §9 ("Proposed for phase L"): --route needs both the methods and the path (L-6).
// Proves SPEC §9 ("Proposed for phase L"): --on is always required (L-4), and --name holds at most two labels (L-3).
func TestNameAddKeyUsage(t *testing.T) {
	f := keyFixture(t)
	base := []string{"open", "--on", "b1", "--name", "k", "--account", "svc:1001"}
	with := func(more ...string) []string { return append(slices.Clone(base), more...) }
	route := []string{"--route", "GET:/"}
	for _, row := range []struct {
		name string
		args []string
	}{
		{"access spelling", with("--access", "key,link", "--to", "port:80")},
		{"access empty", with("--to", "port:80")},
		{"old word open", with("--access", "open", "--to", "port:80")},
		{"old word link,key", with(append([]string{"--access", "link,key", "--to", "port:80"}, route...)...)},
		{"to neither", with(append([]string{"--access", "key"}, route...)...)},
		{"to a path", with("--access", "link", "--to", "/run/app.sock")},
		{"to port without a number", with("--access", "link", "--to", "port:")},
		{"to port not a number", with("--access", "link", "--to", "port:http")},
		{"to unknown kind", with("--access", "link", "--to", "pipe:app")},
		{"key without route", with("--access", "key", "--to", "port:80")},
		{"route without methods", with("--access", "key", "--to", "port:80", "--route", ":/")},
		{"route without path", with("--access", "key", "--to", "port:80", "--route", "GET:")},
		{"route without colon", with("--access", "key", "--to", "port:80", "--route", "/")},
		{"route without key", with("--access", "link", "--to", "port:80", "--route", "GET:/")},
		{"max body without key", with("--access", "link", "--to", "port:80", "--max-body", "5")},
		{"ttl without key", with("--access", "link", "--to", "port:80", "--key-max-ttl", "1h")},
		{"ttl spelling", with(append([]string{"--access", "key", "--to", "port:80", "--key-max-ttl", "soon"}, route...)...)},
		{"no --on", []string{"open", "--to", "port:80", "--access", "link", "--name", "k", "--account", "svc:1001"}},
		{"three labels", with("--access", "link", "--to", "port:80", "--name", "a.b.c")},
		{"the zone held", []string{"open", "--on", "b1", "--to", "port:80", "--access", "link", "--name", "k.example.test"}},
		// Proves SPEC §9 ("Proposed for phase L"): an unlisted portal with public access is refused: an unlisted name is not a credential (L-14).
		{"unlisted and public", []string{"open", "--on", "b1", "--to", "port:80", "--access", "public"}},
		{"old --mode", []string{"open", "--on", "b1", "--mode", "open", "--port", "80", "--name", "k"}},
		{"old --blue", []string{"open", "--blue", "b1", "--to", "port:80", "--access", "link", "--name", "k", "--account", "svc:1001"}},
		{"old --door", []string{"open", "--on", "b1", "--door", "--to", "port:80", "--access", "link"}},
		{"old --methods", with("--access", "key", "--to", "port:80", "--route", "/", "--methods", "GET")},
		// Proves SPEC §6 ("Proposed for phase N"): a socket is named by its plain absolute path: a name, a relative path, "..", a trailing "/", more than 256 bytes and a control byte are refused.
		{"socket a name", with("--access", "link", "--to", "socket:app")},
		{"socket relative", with("--access", "link", "--to", "socket:run/app.sock")},
		{"socket dot dot", with("--access", "link", "--to", "socket:/run/../app.sock")},
		{"socket trailing slash", with("--access", "link", "--to", "socket:/run/app/")},
		{"socket too long", with("--access", "link", "--to", "socket:/"+strings.Repeat("a/", 127)+"ab")},
		{"socket control byte", with("--access", "link", "--to", "socket:/run/a\nb")},
	} {
		if r := f.run(row.args...); r.code != exitUsage {
			t.Errorf("%s: exit %d %q %q", row.name, r.code, r.out, r.err)
		} else if strings.Contains(r.err, "http") && row.name == "to port not a number" {
			t.Errorf("%s: repeats its input: %q", row.name, r.err)
		} else if strings.HasPrefix(row.name, "socket ") && (r.err != "portalgun: "+msgBadSocket+"\n" || strings.Contains(r.err, "run")) {
			t.Errorf("%s: %q; want the fixed text, without the path", row.name, r.err)
		}
	}
	// A method that is not one of the seven is refused by the registry, not a usage error.
	r := f.run(with("--access", "key", "--to", "port:80", "--route", "TRACE:/")...)
	if r.code != exitFail {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if l := f.must(0, "list").out; l != "" {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the unlisted-public refusal is the fixed text, and the pure rule refuses only that pair (L-14).
func TestUnlistedPublicRefusal(t *testing.T) {
	for _, row := range []struct {
		unlisted bool
		mode     grant.Mode
		refused  bool
	}{
		{true, grant.ModeOpen, true},
		{true, grant.ModeLink, false},
		{true, grant.ModeKey, false},
		{true, grant.ModeLinkKey, false},
		{false, grant.ModeOpen, false},
	} {
		if got := unlistedRefusal(row.unlisted, row.mode) != ""; got != row.refused {
			t.Errorf("%+v: refused %v", row, got)
		}
	}
	f := keyFixture(t)
	r := f.run("open", "--on", "b1", "--to", "port:80", "--access", "public")
	if r.code != exitUsage || r.err != "portalgun: "+msgUnlistedPublic+"\n" || r.out != "" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the words of access are public, link, key and link+key, as grants hold open, link, key and link,key, and every listing prints them (L-7).
func TestAccessWords(t *testing.T) {
	for _, row := range []struct {
		word string
		mode grant.Mode
	}{{"public", grant.ModeOpen}, {"link", grant.ModeLink}, {"key", grant.ModeKey}, {"link+key", grant.ModeLinkKey}} {
		if m, ok := accessMode(row.word); !ok || m != row.mode {
			t.Errorf("%s: %q %v", row.word, m, ok)
		}
		if accessWord(row.mode) != row.word {
			t.Errorf("%s: printed %q", row.mode, accessWord(row.mode))
		}
	}
	for _, bad := range []string{"open", "link,key", "", "Public", "key,link", "all"} {
		if _, ok := accessMode(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-14, K-15, K-17, K-16: a protected name of its own needs an account, a fixed name takes none, two accounts may not share a destination, and an open name may not share one with a protected name.
func TestNameAddKeyRefusals(t *testing.T) {
	f := keyFixture(t)
	key := []string{"--route", "GET:/"}
	add := func(want int, args ...string) result {
		f.t.Helper()
		return f.must(want, append([]string{"open", "--on", "b1"}, args...)...)
	}
	r := add(1, "--name", "n", "--access", "key", "--to", "socket:/run/app/app.sock", "--route", "GET:/")
	if !strings.Contains(r.err, "a name that is not open must have an account") {
		t.Fatalf("%q", r.err)
	}
	add(0, append([]string{"--name", "a", "--access", "key", "--to", "socket:/run/app/app.sock", "--account", "svc:1001"}, key...)...)
	r = add(1, append([]string{"--name", "b", "--access", "key", "--to", "socket:/run/app/app.sock", "--account", "other:1002"}, key...)...)
	if !strings.Contains(r.err, "another name of this machine with another account") {
		t.Fatalf("%q", r.err)
	}
	r = add(1, "--name", "c", "--access", "public", "--to", "socket:/run/app/app.sock")
	if !strings.Contains(r.err, "an open name and a name that is not open") {
		t.Fatalf("%q", r.err)
	}
	// Under a wildcard.
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	r = add(1, "--name", "d.apps", "--access", "public", "--to", "socket:/run/app/app.sock")
	if !strings.Contains(r.err, "an open name and a name that is not open") {
		t.Fatalf("fixed open on a protected socket: %q", r.err)
	}
	add(0, append([]string{"--name", "e.apps", "--access", "key", "--to", "socket:/run/app/app.sock"}, key...)...)
	r = add(1, append([]string{"--name", "f.apps", "--access", "key", "--to", "socket:/run/app/app.sock", "--account", "svc:1001"}, key...)...)
	if r.err != "portalgun: "+msgFixedGiven+"\n" {
		t.Fatalf("%q", r.err)
	}
	// The registry holds a name added directly to the same rules: an open name on a protected name's port.
	add(0, "--name", "g", "--access", "link", "--to", "port:9000", "--account", "svc:1001")
	if err := addOpenName(f, "h.example.test", 9000); err == nil {
		t.Fatal("an open name on a protected name's port was added")
	}
}

// addOpenName adds an open name straight to the registry.
func addOpenName(f *fixture, name string, port int) error {
	var err error
	f.withReg(func(r *registry.Registry) {
		err = r.AddNameWith(name, "b1", registry.NameOptions{Mode: grant.ModeOpen, Port: port, Account: &grant.Account{Name: "svc", UID: 1001}}, 10)
	})
	return err
}

// Proves SPEC §6 ("Proposed for phase K") K-54, K-55: an unlisted portal's label is made by the admin, 26 random characters of the alphabet under the wildcard, printed on a line of its own, marked in the list and in the grant, and two runs give two names; a machine with no wildcard is refused.
func TestNameAddDoor(t *testing.T) {
	f := keyFixture(t)
	f.addBlue("b2")
	door := []string{"open", "--on", "b1", "--to", "port:8080", "--access", "link"}
	if r := f.run(door...); r.code != exitFail || r.err != "portalgun: "+msgUnlistedNoWildcard+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.must(0, "machine", "wildcard", "b1", "--label", "apps", "--account", "svc:1001")
	f.publishWildcard("apps", "b1")
	f.must(0, "verify", wildName)
	var got []string
	for _, args := range [][]string{door, {"open", "--on", "b1", "--to", "port:8081", "--access", "link"}} {
		r := f.must(0, args...)
		var found string
		for _, line := range strings.Split(r.out, "\n") {
			if label, ok := strings.CutSuffix(line, ".apps.example.test"); ok && !strings.Contains(line, " ") {
				if found != "" || !names.IsRandomLabel(label, names.DoorNameLen) || len(label) != 26 {
					t.Fatalf("%q", r.out)
				}
				found = line
			}
		}
		if found == "" || !strings.Contains(r.out, "An unlisted portal is not secret") || !strings.Contains(r.out, "gateway r1: accepted") {
			t.Fatalf("%q", r.out)
		}
		got = append(got, found)
	}
	if got[0] == got[1] {
		t.Fatal("two doors have one name")
	}
	e := f.pushedEntry(got[0])
	if e.Kind != grant.KindFixed || !e.Door || e.Account != nil || e.Mode != grant.ModeLink || e.Port != 8080 {
		t.Fatalf("%+v", e)
	}
	if e := f.pushedEntry(got[1]); !e.Door || e.Mode != grant.ModeLink || e.Generation == 0 {
		t.Fatalf("%+v", e)
	}
	if l := f.must(0, "list").out; !strings.Contains(l, got[0]+"\tb1\tlink\tport 8080\tsvc:1001\tactive\tunlisted\n") {
		t.Fatalf("%q", l)
	}
	// b2 has no wildcard.
	if r := f.run("open", "--on", "b2", "--to", "port:80", "--access", "link"); r.code != exitFail {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-22: revoke --keys raises only the key generation, revoke --links on a link+key portal raises only the link generation, and each is refused for a name without that way in.
func TestKeyRevokeAll(t *testing.T) {
	f := keyFixture(t)
	f.activeProtected("lk.example.test", "b1", "--access", "link+key", "--to", "port:8082", "--route", "GET:/", "--account", "svc:1001")
	f.activeProtected("l.example.test", "b1", "--access", "link", "--to", "port:8083", "--account", "svc:1001")
	f.activeProtected("k.example.test", "b1", "--access", "key", "--to", "port:8084", "--route", "GET:/", "--account", "svc:1001")
	f.activeName("o.example.test", "b1")
	f.clk.Advance(time.Minute)
	start := f.pushedEntry("lk.example.test")
	r := f.must(0, "revoke", "lk.example.test", "--keys")
	if !strings.Contains(r.out, "every key of lk.example.test ends when the machine receives the grant") {
		t.Fatalf("%q", r.out)
	}
	after := f.pushedEntry("lk.example.test")
	if after.KeyGeneration <= start.KeyGeneration || after.Generation != start.Generation {
		t.Fatalf("%d,%d -> %d,%d", start.Generation, start.KeyGeneration, after.Generation, after.KeyGeneration)
	}
	f.clk.Advance(time.Minute)
	f.must(0, "revoke", "lk.example.test", "--links")
	again := f.pushedEntry("lk.example.test")
	if again.Generation <= after.Generation || again.KeyGeneration != after.KeyGeneration {
		t.Fatalf("%d,%d -> %d,%d", after.Generation, after.KeyGeneration, again.Generation, again.KeyGeneration)
	}
	f.clk.Advance(time.Minute)
	k := f.pushedEntry("k.example.test")
	f.must(0, "revoke", "k.example.test", "--keys")
	if f.pushedEntry("k.example.test").KeyGeneration <= k.KeyGeneration {
		t.Fatal("a key name's key generation did not rise")
	}
	before := f.red.pushedBytes()
	for _, args := range [][]string{
		{"revoke", "l.example.test", "--keys"},
		{"revoke", "o.example.test", "--keys"},
		{"revoke", "k.example.test", "--links"},
	} {
		if r := f.run(args...); r.code != exitFail || r.out != "" || !strings.Contains(r.err, "has no ") {
			t.Fatalf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a refusal pushed")
	}
	for _, args := range [][]string{{"revoke", "--keys"}, {"key", "nosuch"}, {"key"}} {
		if r := f.run(args...); r.code != exitUsage {
			t.Errorf("%v: %d", args, r.code)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-14: no grant is signed while the registry holds a protected name of its own without an account, as a registry migrated from schema 6 may; the refusal names it and says what to do, and list marks it.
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
	if r.code != exitFail || !strings.Contains(r.err, "m.example.test") || !strings.Contains(r.err, "close") ||
		!strings.Contains(r.err, "--account") || strings.Contains(r.err, "o.example.test") {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a grant was pushed")
	}
	if l := f.must(0, "list").out; !strings.Contains(l, "m.example.test\tb1\tlink\tport 8080\t- (needs an account") {
		t.Fatalf("%q", l)
	}
	f.must(0, "close", "m.example.test")
	f.must(0, "push")
}

// Proves SPEC §6 ("Proposed for phase N"): status prints a socket by its path, with the words of its last walk and last connection.
// Proves SPEC §6 ("Proposed for phase K") K-72, K-76: status prints a socket destination as socket and, for a name with keys, its live keys beside its links and sessions.
func TestStatusSocketAndKeys(t *testing.T) {
	w := newWorld(t)
	owner := uint32(1001)
	w.refresh("b1", func(r *grant.Report) {
		r.Served = []grant.Served{
			{Name: "a.example.test", To: grant.Destination{Kind: grant.DestSocket, Socket: "/run/app/app.sock"}, Owner: &owner, Path: grant.WordOwnedByBlue, Connect: grant.WordOwnedByBlue},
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
		"machine b1: serves a.example.test: socket /run/app/app.sock, path owned by portal-blue, last connection owned by portal-blue, owner 1001\n",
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
