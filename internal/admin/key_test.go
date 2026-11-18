package admin

import (
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

// activeProtected adds a static name for blue with args after the name and
// --blue, publishes its records and verifies it.
func (f *fixture) activeProtected(name, blue string, args ...string) {
	f.t.Helper()
	f.must(0, append([]string{"open", blue, "--name", strings.TrimSuffix(name, "."+testZone)}, args...)...)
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

// Proves SPEC §6 ("Proposed for phase K") K-2, K-4, K-9, K-10, K-11, K-43: the new flags are accepted, and the pushed grant's entry holds the mode, the socket, the route with its methods ascending, and the longest life.
func TestNameAddKeyFlags(t *testing.T) {
	f := keyFixture(t)
	r := f.must(0, "open", "b1", "/run/app/app.sock", "--key", "POST,GET:/api/", "--name", "k", "--max-body", "2048")
	for _, want := range []string{
		"`portalgun key new k.example.test` make on this host", "https://k.example.test/<key>/api/", "Keep that address out of logs",
		"Next: portalgun key new k.example.test",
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
	if e.Access != grant.AccessRestricted || e.Socket != "/run/app/app.sock" || e.Port != 0 ||
		e.Unlisted || e.Route == nil || e.Route.Path != "/api/" ||
		!slices.Equal(e.Route.Methods, []string{"GET", "POST"}) || e.Route.MaxBody != 2048 {
		t.Fatalf("%+v %+v", e, e.Route)
	}
	l := f.must(0, "list").out
	if !strings.Contains(l, "k.example.test b1 /run/app/app.sock link+key GET,POST:/api/ 2048 active - keys 0 links 0\n") {
		t.Fatalf("%q", l)
	}

	// link,key on a port, with the default body and no longest life.
	r = f.must(0, "open", "b1", "8082", "--link", "--key", "GET:/", "--name", "lk")
	if !strings.Contains(r.out, "Link+key access") || !strings.Contains(r.out, "`portalgun link new lk.example.test`") ||
		!strings.Contains(r.out, "`portalgun key new lk.example.test`") {
		t.Fatalf("%q", r.out)
	}
	f.res.publish("lk.example.test")
	f.res.caa["lk.example.test"] = f.res.caa["k.example.test"]
	f.must(0, "verify", "lk.example.test")
	e = f.pushedEntry("lk.example.test")
	if e.Access != grant.AccessRestricted || e.Port != 8082 ||
		e.Route == nil || e.Route.MaxBody != 1<<20 {
		t.Fatalf("%+v %+v", e, e.Route)
	}
}

// Proves SPEC §6 ("Proposed for phase N"), N-33: open takes the machine and the destination as positional arguments; a destination that begins with / is a socket's path, one of digits a port from 1 to 65535 (not 0, not with a leading 0, not signed); exactly one of --public, --link, --key (alone or with --link) is given; --public goes alone and needs --name; --max-body goes with --key; and each refusal is one fixed text that repeats nothing.
func TestOpenUsage(t *testing.T) {
	f := keyFixture(t)
	for _, row := range []struct {
		name string
		args []string
		want string // the fixed text, "" for the general usage
	}{
		{"no destination", []string{"open", "b1", "--link"}, ""},
		{"no machine or destination", []string{"open", "--link"}, ""},
		{"three positionals", []string{"open", "b1", "80", "81", "--link"}, ""},
		{"dest is a word", []string{"open", "b1", "http", "--link"}, msgBadDest},
		{"dest is empty", []string{"open", "b1", "", "--link"}, msgBadDest},
		{"dest is the old form", []string{"open", "b1", "port:80", "--link"}, msgBadDest},
		{"port zero", []string{"open", "b1", "0", "--link"}, msgBadPort},
		{"port with a leading zero", []string{"open", "b1", "080", "--link"}, msgBadPort},
		{"port with a plus", []string{"open", "b1", "+80", "--link"}, msgBadPort},
		{"port with a minus", []string{"open", "b1", "-80", "--link"}, ""},
		{"port above 65535", []string{"open", "b1", "65536", "--link"}, msgBadPort},
		{"port far above", []string{"open", "b1", strings.Repeat("9", 30), "--link"}, msgBadPort},
		{"no access", []string{"open", "b1", "80", "--name", "k"}, msgNeedAccess},
		{"public with link", []string{"open", "b1", "80", "--public", "--link", "--name", "k"}, msgPublicAlone},
		{"public with key", []string{"open", "b1", "80", "--public", "--key", "GET:/", "--name", "k"}, msgPublicAlone},
		{"key twice", []string{"open", "b1", "80", "--key", "GET:/", "--key", "POST:/", "--name", "k"}, msgKeyOnce},
		{"public without a name", []string{"open", "b1", "80", "--public"}, msgPublicNeedsName},
		{"key without methods", []string{"open", "b1", "80", "--key", ":/", "--name", "k"}, msgBadKey},
		{"key without path", []string{"open", "b1", "80", "--key", "GET:", "--name", "k"}, msgBadKey},
		{"key without colon", []string{"open", "b1", "80", "--key", "/", "--name", "k"}, msgBadKey},
		{"key without a value", []string{"open", "b1", "80", "--name", "k", "--key"}, ""},
		{"max body without key", []string{"open", "b1", "80", "--link", "--max-body", "5", "--name", "k"}, msgKeyFlags},
		{"no --key-max-ttl", []string{"open", "b1", "80", "--key", "GET:/", "--key-max-ttl", "1h", "--name", "k"}, ""},
		{"three labels", []string{"open", "b1", "80", "--link", "--name", "a.b.c"}, msgNameShape},
		{"the zone held", []string{"open", "b1", "80", "--link", "--name", "k.example.test"}, msgNameShape},
		{"old --on", []string{"open", "--on", "b1", "80", "--link", "--name", "k"}, ""},
		{"old --to", []string{"open", "b1", "--to", "port:80", "--link", "--name", "k"}, ""},
		{"old --access", []string{"open", "b1", "80", "--access", "link", "--name", "k"}, ""},
		{"old --route", []string{"open", "b1", "80", "--key", "GET:/", "--route", "GET:/", "--name", "k"}, ""},
		{"old --door", []string{"open", "b1", "80", "--door", "--link"}, ""},
		{"socket a name", []string{"open", "b1", "app", "--link", "--name", "k"}, msgBadDest},
		{"socket relative", []string{"open", "b1", "run/app.sock", "--link", "--name", "k"}, msgBadDest},
		{"socket dot dot", []string{"open", "b1", "/run/../app.sock", "--link", "--name", "k"}, msgBadSocket},
		{"socket trailing slash", []string{"open", "b1", "/run/app/", "--link", "--name", "k"}, msgBadSocket},
		{"socket too long", []string{"open", "b1", "/" + strings.Repeat("a/", 127) + "ab", "--link", "--name", "k"}, msgBadSocket},
		{"socket control byte", []string{"open", "b1", "/run/a\nb", "--link", "--name", "k"}, msgBadSocket},
	} {
		r := f.run(row.args...)
		if r.code != exitUsage || r.out != "" {
			t.Errorf("%s: exit %d %q %q", row.name, r.code, r.out, r.err)
			continue
		}
		if row.want != "" && r.err != "portalgun: "+row.want+"\n" {
			t.Errorf("%s: %q; want the fixed text", row.name, r.err)
		}
		if row.want == "" && !strings.HasPrefix(r.err, "usage: portalgun") {
			t.Errorf("%s: %q; want the usage", row.name, r.err)
		}
	}
	// A method that is not one of the seven is refused by the registry, not a usage error.
	r := f.run("open", "b1", "80", "--key", "TRACE:/", "--name", "k")
	if r.code != exitFail {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if l := f.must(0, "list").out; l != "" {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §6 ("Proposed for phase N"), N-33: the three accesses are made by --public, --link, --key and --link with --key, and a destination of digits is a port and one beginning with / a socket.
func TestOpenForms(t *testing.T) {
	f := keyFixture(t)
	for _, args := range [][]string{
		{"open", "b1", "8080", "--public", "--name", "p"},
		{"open", "b1", "8081", "--link", "--name", "l"},
		{"open", "b1", "/run/k/k.sock", "--key", "POST,GET:/api/", "--max-body", "2048", "--name", "k"},
		{"open", "--link", "b1", "--key", "GET:/", "8082", "--name", "lk"},
	} {
		f.must(0, args...)
	}
	want := "k.example.test b1 /run/k/k.sock link+key GET,POST:/api/ 2048 pending - keys 0 links 0\n" +
		"l.example.test b1 port:8081 link - - pending - keys 0 links 0\n" +
		"lk.example.test b1 port:8082 link+key GET:/ 1048576 pending - keys 0 links 0\n" +
		"p.example.test b1 port:8080 public - - pending - keys 0 links 0\n"
	if got := f.must(0, "list").out; got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the words of access every listing prints, until step O3 changes them: public for an open portal, link for a restricted one, link+key for a restricted one with a route (L-7).
func TestAccessWords(t *testing.T) {
	route := &grant.Route{Path: "/", Methods: []string{"GET"}}
	for _, row := range []struct {
		word string
		n    registry.Name
	}{
		{"public", registry.Name{Access: grant.AccessOpen}},
		{"public", registry.Name{Access: grant.AccessOpen, Route: route}},
		{"link", registry.Name{Access: grant.AccessRestricted}},
		{"link+key", registry.Name{Access: grant.AccessRestricted, Route: route}},
	} {
		if accessWord(row.n) != row.word {
			t.Errorf("%+v: printed %q", row.n, accessWord(row.n))
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K") K-14, K-15, K-17, K-16: a protected name of its own needs an account, a fixed name takes none, two accounts may not share a destination, and an open name may not share one with a protected name.
func TestNameAddKeyRefusals(t *testing.T) {
	f := keyFixture(t)
	add := func(want int, args ...string) result {
		f.t.Helper()
		return f.must(want, append([]string{"open", "b1"}, args...)...)
	}
	sock := "/run/app/app.sock"
	add(0, sock, "--name", "a", "--key", "GET:/")
	add(0, sock, "--name", "b", "--key", "GET:/")
	r := add(1, sock, "--name", "c", "--public")
	if !strings.Contains(r.err, "an open portal and a restricted one") {
		t.Fatalf("%q", r.err)
	}
	// Under a wildcard.
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	r = add(1, sock, "--name", "d.apps", "--public")
	if !strings.Contains(r.err, "an open portal and a restricted one") {
		t.Fatalf("fixed open on a protected socket: %q", r.err)
	}
	add(0, sock, "--name", "e.apps", "--key", "GET:/")
	// The registry holds a name added directly to the same rules: an open name on a protected name's port.
	add(0, "9000", "--name", "g", "--link")
	if err := addOpenName(f, "h.example.test", 9000); err == nil {
		t.Fatal("an open name on a protected name's port was added")
	}
}

// addOpenName adds an open name straight to the registry.
func addOpenName(f *fixture, name string, port int) error {
	var err error
	f.withReg(func(r *registry.Registry) {
		err = r.AddNameWith(name, "b1", registry.NameOptions{Access: grant.AccessOpen, Port: port}, 10)
	})
	return err
}

// Proves SPEC §6 ("Proposed for phase K") K-54, K-55: an unlisted portal's label is made by the admin, 26 random characters of the alphabet under the wildcard, printed on a line of its own, marked in the list and in the grant, and two runs give two names; a machine with no wildcard is refused.
func TestNameAddDoor(t *testing.T) {
	f := keyFixture(t)
	f.addBlue("b2")
	door := []string{"open", "b1", "8080", "--link"}
	if r := f.run(door...); r.code != exitFail || r.err != "portalgun: "+msgUnlistedNoWildcard+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	f.publishWildcard("apps", "b1")
	f.must(0, "verify", wildName)
	var got []string
	for _, args := range [][]string{door, {"open", "b1", "8081", "--link"}} {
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
	if e.Kind != grant.KindFixed || !e.Unlisted || e.Access != grant.AccessRestricted || e.Port != 8080 {
		t.Fatalf("%+v", e)
	}
	if e := f.pushedEntry(got[1]); !e.Unlisted || e.Access != grant.AccessRestricted {
		t.Fatalf("%+v", e)
	}
	if l := f.must(0, "list").out; !strings.Contains(l, got[0]+" b1 port:8080 link - - active unlisted keys 0 links 0\n") {
		t.Fatalf("%q", l)
	}
	// b2 has no wildcard.
	if r := f.run("open", "b2", "80", "--link"); r.code != exitFail {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §6 ("Proposed for phase N"): status prints a socket by its path, with the words of its last walk and last connection.
func TestStatusSocket(t *testing.T) {
	w := newWorld(t)
	w.refresh("b1", func(r *grant.Report) {
		r.Served = []grant.Served{
			{Name: "a.example.test", Socket: "/run/app/app.sock", Path: grant.WordOwnedByBlue, Connect: grant.WordOwnedByBlue},
			{Name: "b.example.test", Port: 9090},
		}
	})
	r := w.run("status")
	if r.code != 0 {
		t.Fatalf("%d %s %s", r.code, r.out, r.err)
	}
	for _, want := range []string{
		"machine b1: serves a.example.test: socket /run/app/app.sock, path owned by portal-blue, last connection owned by portal-blue\n",
		"machine b1: serves b.example.test: port 9090, reachable by any local account\n",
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
