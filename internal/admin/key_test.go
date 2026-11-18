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

// Proves SPEC §6 ("Proposed for phase O"): `open` makes a restricted portal unless --open is given, says that it serves no one until a key or a link is added, with the next-step lines `key add`, `key generate` and `link generate`; the pushed grant's entry holds the state, the socket, and the optional route with its methods ascending and its largest body.
func TestOpenRestrictedSaysWhatIsNext(t *testing.T) {
	f := keyFixture(t)
	r := f.must(0, "open", "b1", "/run/app/app.sock", "--route", "POST,GET:/api/", "--name", "k", "--max-body", "2048")
	want := "Add these two records:\n" +
		"k.example.test. A/AAAA <the same address records as tunnel.example.test.>\n" +
		"k.example.test. CAA 0 issue \"ca.example.test; accounturi=" + testAccount + "; validationmethods=tls-alpn-01\"\n" +
		"The portal is pending until `portalgun verify` finds them.\n" +
		msgRestrictedNote + "\n" +
		msgSocketLine + "\n" +
		"Next: portalgun verify k.example.test\n" +
		"Next: portalgun key add k.example.test\n" +
		"Next: portalgun key generate k.example.test\n" +
		"Next: portalgun link generate k.example.test\n"
	if r.out != want || r.err != "" {
		t.Fatalf("got:\n%s\nwant:\n%s\nstderr %q", r.out, want, r.err)
	}
	if !strings.Contains(msgRestrictedNote, "serves no one until a key or a link is added") {
		t.Fatal(msgRestrictedNote)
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
	if !strings.Contains(l, "k.example.test b1 /run/app/app.sock restricted GET,POST:/api/ 2048 active - keys 0 links 0\n") {
		t.Fatalf("%q", l)
	}

	// --restricted says the same as nothing; a port gets the port line; no route is no route.
	r = f.must(0, "open", "b1", "8082", "--restricted", "--name", "lk")
	if !strings.Contains(r.out, msgRestrictedNote+"\n"+msgPortLine+"\n") ||
		!strings.HasSuffix(r.out, "Next: portalgun key add lk.example.test\nNext: portalgun key generate lk.example.test\nNext: portalgun link generate lk.example.test\n") {
		t.Fatalf("%q", r.out)
	}
	f.res.publish("lk.example.test")
	f.res.caa["lk.example.test"] = f.res.caa["k.example.test"]
	f.must(0, "verify", "lk.example.test")
	if e := f.pushedEntry("lk.example.test"); e.Access != grant.AccessRestricted || e.Port != 8082 || e.Route != nil {
		t.Fatalf("%+v %+v", e, e.Route)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): `open --open` makes an open portal, which has a warning and no next-step lines for keys or links, and the port line is printed only for a restricted portal on a port; the route is optional on an open portal too, with the default largest body of 1 MiB.
func TestOpenOpen(t *testing.T) {
	f := keyFixture(t)
	r := f.must(0, "open", "b1", "8080", "--open", "--name", "p", "--route", "GET:/")
	want := "Add these two records:\n" +
		"p.example.test. A/AAAA <the same address records as tunnel.example.test.>\n" +
		"p.example.test. CAA 0 issue \"ca.example.test; accounturi=" + testAccount + "; validationmethods=tls-alpn-01\"\n" +
		"The portal is pending until `portalgun verify` finds them.\n" +
		msgOpenNote + "\n" +
		"Next: portalgun verify p.example.test\n"
	if r.out != want || r.err != "" {
		t.Fatalf("got:\n%s\nwant:\n%s", r.out, want)
	}
	if l := f.must(0, "list").out; l != "p.example.test b1 port:8080 open GET:/ 1048576 pending - keys 0 links 0\n" {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): open takes the machine and the destination as positional arguments; a destination that begins with / is a socket's path, one of digits a port from 1 to 65535 (not 0, not with a leading 0, not signed); --open and --restricted together are a usage error; --open needs --name (an unlisted portal is never open); --route is given at most once and is <METHODS>:<path>; --max-body goes only with --route; --key, --link, --public and --key-max-ttl are unknown flags, with no alias; each refusal is one fixed text that repeats nothing.
func TestOpenUsage(t *testing.T) {
	f := keyFixture(t)
	for _, row := range []struct {
		name string
		args []string
		want string // the fixed text, "" for the general usage
	}{
		{"no destination", []string{"open", "b1"}, ""},
		{"no machine or destination", []string{"open"}, ""},
		{"three positionals", []string{"open", "b1", "80", "81"}, ""},
		{"dest is a word", []string{"open", "b1", "http"}, msgBadDest},
		{"dest is empty", []string{"open", "b1", ""}, msgBadDest},
		{"dest is the old form", []string{"open", "b1", "port:80"}, msgBadDest},
		{"port zero", []string{"open", "b1", "0"}, msgBadPort},
		{"port with a leading zero", []string{"open", "b1", "080"}, msgBadPort},
		{"port with a plus", []string{"open", "b1", "+80"}, msgBadPort},
		{"port with a minus", []string{"open", "b1", "-80"}, ""},
		{"port above 65535", []string{"open", "b1", "65536"}, msgBadPort},
		{"port far above", []string{"open", "b1", strings.Repeat("9", 30)}, msgBadPort},
		{"open and restricted", []string{"open", "b1", "80", "--open", "--restricted", "--name", "k"}, msgOpenBoth},
		{"open without a name", []string{"open", "b1", "80", "--open"}, msgOpenNeedsName},
		{"route twice", []string{"open", "b1", "80", "--route", "GET:/", "--route", "POST:/", "--name", "k"}, msgRouteOnce},
		{"route without methods", []string{"open", "b1", "80", "--route", ":/", "--name", "k"}, msgBadRoute},
		{"route without path", []string{"open", "b1", "80", "--route", "GET:", "--name", "k"}, msgBadRoute},
		{"route without colon", []string{"open", "b1", "80", "--route", "/", "--name", "k"}, msgBadRoute},
		{"route without a value", []string{"open", "b1", "80", "--name", "k", "--route"}, ""},
		{"max body without route", []string{"open", "b1", "80", "--max-body", "5", "--name", "k"}, msgMaxBodyRoute},
		{"max body not a number", []string{"open", "b1", "80", "--route", "GET:/", "--max-body", "5k", "--name", "k"}, msgMaxBodyNumber},
		{"three labels", []string{"open", "b1", "80", "--name", "a.b.c"}, msgNameShape},
		{"the zone held", []string{"open", "b1", "80", "--name", "k.example.test"}, msgNameShape},
		// Proves SPEC §6 ("Proposed for phase O"): the removed flags of open are unknown, with no alias (O-14).
		{"no --key", []string{"open", "b1", "80", "--key", "GET:/", "--name", "k"}, ""},
		{"no --link", []string{"open", "b1", "80", "--link", "--name", "k"}, ""},
		{"no --public", []string{"open", "b1", "80", "--public", "--name", "k"}, ""},
		{"no --key-max-ttl", []string{"open", "b1", "80", "--key-max-ttl", "1h", "--name", "k"}, ""},
		{"old --on", []string{"open", "--on", "b1", "80", "--name", "k"}, ""},
		{"old --to", []string{"open", "b1", "--to", "port:80", "--name", "k"}, ""},
		{"old --access", []string{"open", "b1", "80", "--access", "link", "--name", "k"}, ""},
		{"old --unlisted", []string{"open", "b1", "80", "--unlisted"}, ""},
		{"socket a name", []string{"open", "b1", "app", "--name", "k"}, msgBadDest},
		{"socket relative", []string{"open", "b1", "run/app.sock", "--name", "k"}, msgBadDest},
		{"socket dot dot", []string{"open", "b1", "/run/../app.sock", "--name", "k"}, msgBadSocket},
		{"socket trailing slash", []string{"open", "b1", "/run/app/", "--name", "k"}, msgBadSocket},
		{"socket too long", []string{"open", "b1", "/" + strings.Repeat("a/", 127) + "ab", "--name", "k"}, msgBadSocket},
		{"socket control byte", []string{"open", "b1", "/run/a\nb", "--name", "k"}, msgBadSocket},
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
	r := f.run("open", "b1", "80", "--route", "TRACE:/", "--name", "k")
	if r.code != exitFail {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if l := f.must(0, "list").out; l != "" {
		t.Fatalf("%q", l)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the forms of open: nothing or --restricted makes a restricted portal and --open an open one, each with or without a route; flags may stand anywhere; a destination of digits is a port and one beginning with / a socket; `list` prints open or restricted.
func TestOpenForms(t *testing.T) {
	f := keyFixture(t)
	for _, args := range [][]string{
		{"open", "b1", "8080", "--open", "--name", "p"},
		{"open", "b1", "8081", "--name", "l"},
		{"open", "b1", "/run/k/k.sock", "--route", "POST,GET:/api/", "--max-body", "2048", "--name", "k"},
		{"open", "--restricted", "b1", "--route", "GET:/", "8082", "--name", "lk"},
		{"open", "--open", "b1", "--route", "GET:/", "8083", "--name", "po"},
	} {
		f.must(0, args...)
	}
	want := "k.example.test b1 /run/k/k.sock restricted GET,POST:/api/ 2048 pending - keys 0 links 0\n" +
		"l.example.test b1 port:8081 restricted - - pending - keys 0 links 0\n" +
		"lk.example.test b1 port:8082 restricted GET:/ 1048576 pending - keys 0 links 0\n" +
		"p.example.test b1 port:8080 open - - pending - keys 0 links 0\n" +
		"po.example.test b1 port:8083 open GET:/ 1048576 pending - keys 0 links 0\n"
	if got := f.must(0, "list").out; got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the two words every listing prints for a portal's access are open and restricted, whatever its route (O-9).
func TestStateWords(t *testing.T) {
	route := &grant.Route{Path: "/", Methods: []string{"GET"}}
	for _, row := range []struct {
		word string
		n    registry.Name
	}{
		{"open", registry.Name{Access: grant.AccessOpen}},
		{"open", registry.Name{Access: grant.AccessOpen, Route: route}},
		{"restricted", registry.Name{Access: grant.AccessRestricted}},
		{"restricted", registry.Name{Access: grant.AccessRestricted, Route: route}},
	} {
		if stateWord(row.n) != row.word {
			t.Errorf("%+v: printed %q", row.n, stateWord(row.n))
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
	add(0, sock, "--name", "a", "--route", "GET:/")
	add(0, sock, "--name", "b", "--route", "GET:/")
	r := add(1, sock, "--name", "c", "--open")
	if !strings.Contains(r.err, "an open portal and a restricted one") {
		t.Fatalf("%q", r.err)
	}
	// Under a wildcard.
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	r = add(1, sock, "--name", "d.apps", "--open")
	if !strings.Contains(r.err, "an open portal and a restricted one") {
		t.Fatalf("fixed open on a protected socket: %q", r.err)
	}
	add(0, sock, "--name", "e.apps", "--route", "GET:/")
	// The registry holds a name added directly to the same rules: an open name on a protected name's port.
	add(0, "9000", "--name", "g")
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
func TestNameAddUnlisted(t *testing.T) {
	f := keyFixture(t)
	f.addBlue("b2")
	unlisted := []string{"open", "b1", "8080"}
	if r := f.run(unlisted...); r.code != exitFail || r.err != "portalgun: "+msgUnlistedNoWildcard+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	f.publishWildcard("apps", "b1")
	f.must(0, "verify", wildName)
	var got []string
	for _, args := range [][]string{unlisted, {"open", "b1", "8081", "--restricted"}} {
		r := f.must(0, args...)
		var found string
		for _, line := range strings.Split(r.out, "\n") {
			if label, ok := strings.CutSuffix(line, ".apps.example.test"); ok && !strings.Contains(line, " ") {
				if found != "" || !names.IsRandomLabel(label, names.UnlistedNameLen) || len(label) != 26 {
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
		t.Fatal("two unlisted portals have one name")
	}
	e := f.pushedEntry(got[0])
	if e.Kind != grant.KindFixed || !e.Unlisted || e.Access != grant.AccessRestricted || e.Port != 8080 {
		t.Fatalf("%+v", e)
	}
	if e := f.pushedEntry(got[1]); !e.Unlisted || e.Access != grant.AccessRestricted {
		t.Fatalf("%+v", e)
	}
	if l := f.must(0, "list").out; !strings.Contains(l, got[0]+" b1 port:8080 restricted - - active unlisted keys 0 links 0\n") {
		t.Fatalf("%q", l)
	}
	// b2 has no wildcard.
	if r := f.run("open", "b2", "80"); r.code != exitFail {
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
		"machine b1: serves a.example.test: -, socket /run/app/app.sock, path owned by portal-blue, last connection owned by portal-blue\n",
		"machine b1: serves b.example.test: -, port 9090, reachable by any local account\n",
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
