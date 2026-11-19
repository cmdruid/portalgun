package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

// Proves SPEC §9 ("Proposed for phase P"): each usage error of `set` is one fixed line that repeats nothing, with exit 2, and nothing is changed (P-B2).
func TestSetUsage(t *testing.T) {
	f := credFixture(t)
	before := f.red.pushedBytes()
	rows := []struct {
		proof string
		args  []string
		err   string // "" for the command's full forms
	}{
		// Proves SPEC §9 ("Proposed for phase P"): set needs at least one change (P-B2).
		{"no change", []string{"k.example.test"}, msgSetNeedsChange},
		// Proves SPEC §9 ("Proposed for phase P"): --route and --no-route go apart (P-B2).
		{"route and no-route", []string{"k.example.test", "--route", "GET:/", "--no-route"}, msgSetRouteApart},
		// Proves SPEC §9 ("Proposed for phase P"): --route is given once (P-B2).
		{"route twice", []string{"k.example.test", "--route", "GET:/", "--route", "GET:/a"}, msgRouteOnce},
		// Proves SPEC §9 ("Proposed for phase P"): --no-route takes no --max-body (P-B2).
		{"no-route with max-body", []string{"k.example.test", "--no-route", "--max-body", "5"}, msgSetNoRouteBody},
		// Proves SPEC §9 ("Proposed for phase P"): --to is read with open's words (P-B2).
		{"to neither", []string{"k.example.test", "--to", "sock"}, msgBadDest},
		{"to port 0", []string{"k.example.test", "--to", "0"}, msgBadPort},
		{"to leading zero", []string{"k.example.test", "--to", "08080"}, msgBadPort},
		{"to bad socket", []string{"k.example.test", "--to", "/"}, msgBadSocket},
		// Proves SPEC §9 ("Proposed for phase P"): --route and --max-body are read with open's words (P-B2).
		{"route shape", []string{"k.example.test", "--route", "GET"}, msgBadRoute},
		{"max-body number", []string{"k.example.test", "--max-body", "lots"}, msgMaxBodyNumber},
		// Proves SPEC §9 ("Proposed for phase P"): --open and --restricted are not flags of set: access is changed by closing and opening (P-B2).
		{"open", []string{"k.example.test", "--open"}, ""},
		{"restricted", []string{"k.example.test", "--restricted"}, ""},
		{"no portal", []string{"--to", "80"}, ""},
		{"a second positional", []string{"8081", "9090"}, ""},
	}
	for _, row := range rows {
		t.Run(row.proof, func(t *testing.T) {
			r := f.run(append([]string{"set"}, row.args...)...)
			want := "portalgun: " + row.err + "\n"
			if row.err == "" {
				want = formsOf([]string{"set"})
			}
			if r.code != exitUsage || r.out != "" || r.err != want {
				t.Fatalf("%d %q %q", r.code, r.out, r.err)
			}
		})
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a usage error pushed")
	}
}

// portal is the portal's row as the registry holds it.
func (f *fixture) portal(name string) registry.Name {
	f.t.Helper()
	var n registry.Name
	f.withReg(func(r *registry.Registry) {
		var err error
		if n, err = r.GetName(name); err != nil {
			f.t.Fatal(err)
		}
	})
	return n
}

// Proves SPEC §6 ("Proposed for phase P"): --route makes the route, with --max-body or 1 MiB; --max-body alone changes the body of the route held, and is refused on a portal with none; --no-route removes the route; each is signed and pushed (P-B3, P-B8).
func TestSetRoute(t *testing.T) {
	f := credFixture(t)
	before := f.red.pushedBytes()
	if r := f.run("set", "l.example.test", "--max-body", "5"); r.code != exitFail || r.err != "portalgun: "+msgSetNoRoute+"\n" || r.out != "" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a refusal pushed")
	}
	steps := []struct {
		args  []string
		route *grant.Route
	}{
		{[]string{"--max-body", "5"}, &grant.Route{Path: "/api/v1", Methods: []string{"GET", "POST"}, MaxBody: 5}},
		{[]string{"--route", "PUT,GET:/x"}, &grant.Route{Path: "/x", Methods: []string{"GET", "PUT"}, MaxBody: defaultMaxBody}},
		{[]string{"--route", "GET:/y", "--max-body", "7"}, &grant.Route{Path: "/y", Methods: []string{"GET"}, MaxBody: 7}},
		{[]string{"--no-route"}, nil},
	}
	for _, s := range steps {
		f.clk.Advance(time.Minute)
		r := f.must(0, append([]string{"set", "k.example.test"}, s.args...)...)
		if !strings.Contains(r.out, "gateway r1: accepted") {
			t.Fatalf("%v: %q", s.args, r.out)
		}
		e := f.pushedEntry("k.example.test")
		if fmt.Sprint(e.Route) != fmt.Sprint(s.route) || e.Port != 8081 || e.Access != grant.AccessRestricted {
			t.Fatalf("%v: %+v", s.args, e)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase P"): values equal to those held print `portal <name> unchanged`, exit 0, and nothing is recorded or pushed; the gateway is not made pending (P-B6).
func TestSetUnchanged(t *testing.T) {
	f := credFixture(t)
	before := f.red.pushedBytes()
	for _, args := range [][]string{
		{"k.example.test", "--to", "8081"},
		{"k.example.test", "--route", "POST,GET:/api/v1"},
		{"k.example.test", "--route", "GET,POST:/api/v1", "--max-body", "1048576", "--to", "8081"},
		{"l.example.test", "--no-route"},
	} {
		r := f.run(append([]string{"set"}, args...)...)
		if r.code != exitOK || r.out != "portal "+args[0]+" unchanged\n" || r.err != "" {
			t.Fatalf("%v: %d %q %q", args, r.code, r.out, r.err)
		}
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("pushed")
	}
	f.withReg(func(r *registry.Registry) {
		red, err := r.GetRed("r1")
		if err != nil || red.Pending {
			t.Fatalf("pending %v %v", red.Pending, err)
		}
		acts, err := r.Actions(10000)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range acts {
			if strings.HasPrefix(a.Text, "set ") {
				t.Fatalf("recorded: %q", a.Text)
			}
		}
	})
}

// Proves SPEC §6 ("Proposed for phase P"): a pending portal is changed in the registry and nothing is pushed: `portal <name> changed; it is pending until verify` (P-B7).
// Proves SPEC §6 ("Proposed for phase P"): on a pending portal set prints what open says of its access and destination, the port warning of a restricted portal included.
func TestSetPending(t *testing.T) {
	f := credFixture(t)
	f.must(0, "open", "b1", "8090", "--name", "p")
	before := f.red.pushedBytes()
	r := f.must(0, "set", "p.example.test", "--to", "8091")
	if r.out != "portal p.example.test changed; it is pending until verify\n"+msgRestrictedNote+"\n"+msgPortLine+"\n" || r.err != "" {
		t.Fatalf("%q %q", r.out, r.err)
	}
	r = f.must(0, "set", "p.example.test", "--to", "/run/svc/p.sock", "--route", "GET:/")
	if r.out != "portal p.example.test changed; it is pending until verify\n"+msgRestrictedNote+"\n"+msgSocketLine+"\n" || r.err != "" {
		t.Fatalf("%q %q", r.out, r.err)
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("pushed")
	}
	if n := f.portal("p.example.test"); n.Socket != "/run/svc/p.sock" || n.Route == nil || n.State != registry.StatePending {
		t.Fatalf("%+v", n)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): an active portal's change prints `portal <name> changed`, its new list line and what open says of its access and destination, then signs and pushes; the grant keeps its keys and links (P-B1, P-B8).
// Proves SPEC §6 ("Proposed for phase P"): on a restricted portal, `set --to` says on standard error that its sessions end and how many keys made for the old destination now reach the new one (P-B10).
// Proves SPEC §6 ("Proposed for phase P"): the portal is named as close names it: a port or the end of a socket's path is answered with the full name on standard error (P-B4).
func TestSetActive(t *testing.T) {
	f := credFixture(t)
	f.must(0, "key", "generate", "l.example.test")
	f.clk.Advance(time.Minute)
	f.newLink()
	f.clk.Advance(time.Minute)
	keys, links := f.pushedEntry("l.example.test").Keys, f.pushedEntry("l.example.test").Links
	r := f.must(0, "set", "8082", "--to", "/run/svc/l.sock")
	want := "portal l.example.test changed\n" +
		"l.example.test b1 /run/svc/l.sock restricted - - active - keys 1 links 1\n" +
		// The list holds a key and a link, so the note that it is empty is not
		// printed: only what the destination asks of the machine.
		msgSocketLine + "\n" +
		"gateway r1: accepted\n"
	if r.out != want {
		t.Fatalf("stdout %q", r.out)
	}
	wantErr := "portal l.example.test\n" + msgSetSessionsEnd + "\n" +
		"1 keys made for the old destination are now sent to the new one; remove those the new service must not see (key revoke)\n"
	if r.err != wantErr {
		t.Fatalf("stderr %q", r.err)
	}
	e := f.pushedEntry("l.example.test")
	if e.Socket != "/run/svc/l.sock" || e.Port != 0 || fmt.Sprint(e.Keys) != fmt.Sprint(keys) || len(e.Links) != len(links) || e.Links[0].ID != links[0].ID {
		t.Fatalf("%+v", e)
	}
	// A route change on a restricted portal says neither line; nor does a
	// destination change on an open portal, nor one on a restricted portal
	// with no keys or links.
	f.clk.Advance(time.Minute)
	if r := f.must(0, "set", "l.sock", "--route", "GET:/"); r.err != "portal l.example.test\n" {
		t.Fatalf("route: %q", r.err)
	}
	f.activeName("o.example.test", "b1")
	f.clk.Advance(time.Minute)
	if r := f.must(0, "set", "o.example.test", "--to", "9999"); r.err != "" || !strings.Contains(r.out, msgOpenNote) {
		t.Fatalf("open: %q %q", r.out, r.err)
	}
	f.clk.Advance(time.Minute)
	if r := f.must(0, "set", "k.example.test", "--to", "8099"); r.err != "" || !strings.Contains(r.out, msgPortLine) {
		t.Fatalf("no credentials: %q %q", r.out, r.err)
	}
	// set takes the full name, exactly: a prefix is no portal.
	if r := f.run("set", "k.exa", "--to", "8100"); r.code != exitFail || r.err != "portalgun: "+msgNoMatch+"\n" {
		t.Fatalf("%d %q", r.code, r.err)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): the change is kept when the push does not go through, with exit 3 (P-B8).
func TestSetPushPending(t *testing.T) {
	f := credFixture(t)
	f.tr.inner = transportFunc(func(context.Context, string, []byte) ([]byte, error) { return nil, errors.New("down") })
	r := f.run("set", "k.example.test", "--to", "8095")
	if r.code != exitPending || !strings.Contains(r.out, "portal k.example.test changed\n") {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if n := f.portal("k.example.test"); n.Port != 8095 {
		t.Fatalf("%+v", n)
	}
}

// Proves SPEC §6 ("Proposed for phase P"): a new destination is judged by the rule of one destination against the machine's other portals, both ways, and a machine's wildcard is refused in fixed words (P-B4, P-B5).
func TestSetRefusals(t *testing.T) {
	f := credFixture(t)
	f.activeName("o.example.test", "b1") // open, on port 8080
	f.must(0, "machine", "wildcard", "b1", "--label", "apps")
	before := f.red.pushedBytes()
	for _, row := range []struct {
		args []string
		err  string
	}{
		{[]string{"l.example.test", "--to", "8080"}, "an open portal and a restricted one cannot lead to one destination"},
		{[]string{"o.example.test", "--to", "8082"}, "an open portal and a restricted one cannot lead to one destination"},
		{[]string{"*.apps.example.test", "--to", "80"}, msgSetWildcard},
		{[]string{"nosuch.example.test", "--to", "80"}, msgNoMatch},
	} {
		r := f.run(append([]string{"set"}, row.args...)...)
		if r.code != exitFail || r.out != "" || !strings.HasPrefix(r.err, "portalgun: ") || !strings.HasSuffix(r.err, row.err+"\n") {
			t.Errorf("%v: %d %q %q", row.args, r.code, r.out, r.err)
		}
	}
	if string(f.red.pushedBytes()) != string(before) {
		t.Fatal("a refusal pushed")
	}
}
