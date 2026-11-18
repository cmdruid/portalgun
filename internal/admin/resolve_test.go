package admin

import (
	"strings"
	"testing"
)

// Proves SPEC §6 ("Proposed for phase N"), N-34: a portal is found by its exact full name; else, for digits, by the one port; else by the end of a socket's path (after a "/"); else, where a prefix is allowed, by the start of its name; the first step with exactly one match wins, a step with several refuses, none refuses, and the refusals repeat nothing.
func TestResolvePortal(t *testing.T) {
	all := []portalDest{
		{Name: "app.example.test", Port: 8080},
		{Name: "apps.example.test", Port: 8081},
		{Name: "api.example.test", Socket: "/run/api/api.sock"},
		{Name: "web.example.test", Socket: "/run/web/web.sock"},
		{Name: "web2.example.test", Socket: "/run/web2/web.sock"},
		{Name: "twin.example.test", Port: 9000},
		{Name: "twin2.example.test", Port: 9000},
		{Name: "*.shop.example.test"},
		{Name: "8080.example.test", Port: 7000},
	}
	for _, row := range []struct {
		why    string
		arg    string
		prefix bool
		want   string
		short  bool
		refuse string
	}{
		{"an exact full name", "app.example.test", true, "app.example.test", false, ""},
		{"an exact full name wins over a prefix of others", "app.example.test", true, "app.example.test", false, ""},
		{"an exact full name without prefix steps", "web.example.test", false, "web.example.test", false, ""},
		{"a wildcard by its name", "*.shop.example.test", false, "*.shop.example.test", false, ""},
		{"a port that one portal leads to", "8081", true, "apps.example.test", true, ""},
		{"a port that two portals lead to", "9000", true, "", false, msgManyMatch},
		{"a port that none leads to falls on to the next steps", "8082", true, "", false, msgNoMatch},
		{"a port is not a prefix of a name", "8080", true, "app.example.test", true, ""},
		{"a port with a leading zero is no port", "08080", true, "", false, msgNoMatch},
		{"port zero is no port", "0", true, "", false, msgNoMatch},
		{"the last part of a socket's path", "api.sock", true, "api.example.test", true, ""},
		{"the last parts of a path", "api/api.sock", true, "api.example.test", true, ""},
		{"a whole path", "/run/api/api.sock", false, "api.example.test", true, ""},
		{"a last part that two paths end in", "web.sock", true, "", false, msgManyMatch},
		{"the last part is a whole part", "pi.sock", false, "", false, msgNoMatch},
		{"a unique prefix of a name", "ap", true, "", false, msgManyMatch},
		{"a longer unique prefix", "apps", true, "apps.example.test", true, ""},
		{"a wildcard prefix", "*.sh", true, "*.shop.example.test", true, ""},
		{"a prefix is not allowed", "apps", false, "", false, msgNoMatch},
		{"a prefix of two", "web", true, "", false, msgManyMatch},
		{"nothing matches", "zzz", true, "", false, msgNoMatch},
		{"empty", "", true, "", false, msgNoMatch},
	} {
		got, short, why := resolvePortal(row.arg, all, row.prefix)
		if got != row.want || short != row.short || why != row.refuse {
			t.Errorf("%s (%q): got %q %v %q, want %q %v %q", row.why, row.arg, got, short, why, row.want, row.short, row.refuse)
		}
		if why != "" && row.arg != "" && strings.Contains(why, row.arg) {
			t.Errorf("%s: the refusal repeats the input: %q", row.why, why)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"), N-34: a command that was given a short form prints the full name it resolved to on standard error before it acts, and one given the full name prints nothing of the kind.
func TestShortNamesAreAnswered(t *testing.T) {
	f := keyFixture(t)
	f.activeProtected("notes.example.test", "b1", "8081", "--link")
	f.must(0, "open", "b1", "/run/svc/svc.sock", "--link", "--name", "sock")
	for _, arg := range []string{"8081", "notes"} {
		r := f.run("link", "new", arg)
		if r.code != exitOK || !strings.Contains(r.err, "portal notes.example.test\n") || !strings.HasPrefix(r.out, "https://notes.example.test/.portalgun/link?t=") {
			t.Fatalf("%s: %d %q %q", arg, r.code, r.out, r.err)
		}
	}
	r := f.run("link", "list", "notes.example.test")
	if r.code != exitOK || strings.Contains(r.err, "portal notes.example.test\n") {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if r := f.run("close", "svc.sock"); r.code != exitOK || !strings.Contains(r.err, "portal sock.example.test\n") {
		t.Fatalf("close by the end of a path: %d %q %q", r.code, r.out, r.err)
	}
	if r := f.run("close", "note"); r.code != exitFail || r.err != "portalgun: "+msgNoMatch+"\n" {
		t.Fatalf("close by a prefix: %d %q", r.code, r.err)
	}
}
