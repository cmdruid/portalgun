package bluecmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/control"
)

// Proves SPEC §9: a duration is a whole number and one unit, s, m, h or d;
// nothing else is accepted.
func TestParseDuration(t *testing.T) {
	for _, c := range []struct {
		in   string
		want int64
		ok   bool
	}{
		{"90m", 5400, true},
		{"24h", 86400, true},
		{"7d", 604800, true},
		{"45s", 45, true},
		{"2147483647s", 2147483647, true},
		{"2147483648s", 0, false}, // over the most a request carries
		{"24856d", 0, false},      // 24856 days is over it
		{"99999999999999999999d", 0, false},
		{"", 0, false},
		{"h", 0, false},
		{"90", 0, false},    // no unit
		{"1h30m", 0, false}, // two units
		{"1.5h", 0, false},  // a fraction
		{"-1h", 0, false},   // a sign
		{"+1h", 0, false},
		{" 1h", 0, false}, // a space
		{"1 h", 0, false},
		{"1h ", 0, false},
		{"0h", 0, false},
		{"0s", 0, false},
		{"01h", 0, false}, // a leading zero
		{"1H", 0, false},
		{"1w", 0, false},
	} {
		got, ok := parseDuration(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("%q: %d, %v; want %d, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// Proves SPEC §9: a duration is printed in the form the command accepts.
func TestFormatDuration(t *testing.T) {
	for in, want := range map[int64]string{43200: "12h", 5400: "90m", 604800: "7d", 61: "61s", 1: "1s", 86400: "1d"} {
		if got := formatDuration(in); got != want {
			t.Errorf("%d: %q; want %q", in, got, want)
		}
		if back, ok := parseDuration(want); !ok || back != in {
			t.Errorf("%q does not parse back to %d", want, in)
		}
	}
}

// Proves SPEC §6 and §9: `link new` sends the options it was given, the
// defaults for those it was not, and an idle timeout of 2h or the session's
// lifetime if that is shorter.
func TestLinkNewSendsOptions(t *testing.T) {
	for _, c := range []struct {
		args []string
		want control.Request
	}{
		{nil, control.Request{TTL: 86400, Uses: 1, Session: 43200, Idle: 7200}},
		{[]string{"--ttl", "2h", "--uses", "2", "--session", "1h", "--payload", `{"user":"ada"}`},
			control.Request{TTL: 7200, Uses: 2, Session: 3600, Idle: 3600, Payload: `{"user":"ada"}`}},
		{[]string{"--session", "7d"}, control.Request{TTL: 86400, Uses: 1, Session: 604800, Idle: 7200}},
		{[]string{"--idle", "30m", "--ttl", "7d"}, control.Request{TTL: 604800, Uses: 1, Session: 43200, Idle: 1800}},
		{[]string{"--idle", "2h", "--session", "1h"}, control.Request{TTL: 86400, Uses: 1, Session: 3600, Idle: 7200}},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return linkAnswer(t, "wiki.example.test") })
		args := append([]string{"link", "new", "wiki.example.test", "--control", path}, c.args...)
		if r := runMain(t, args...); r.code != 0 {
			t.Fatalf("%q: exit %d: %s", c.args, r.code, r.stderr)
		}
		g := got()
		if len(g) != 1 || g[0].TTL != c.want.TTL || g[0].Uses != c.want.Uses || g[0].Session != c.want.Session ||
			g[0].Idle != c.want.Idle || g[0].Payload != c.want.Payload {
			t.Errorf("%q: sent %+v; want %+v", c.args, g, c.want)
		}
	}
}

// Proves SPEC §9: a bad duration, a bad --uses or a payload the request
// cannot carry is refused before anything is sent: a usage error for the
// first two, a fixed message for the payload, both exit 2.
func TestLinkNewBadOptions(t *testing.T) {
	long := strings.Repeat("a", 1025)
	for _, c := range []struct {
		args    []string
		message bool
	}{
		{[]string{"--ttl", "1h30m"}, false},
		{[]string{"--ttl", "24"}, false},
		{[]string{"--session", "0h"}, false},
		{[]string{"--idle", "-1h"}, false},
		{[]string{"--uses", "0"}, false},
		{[]string{"--uses", "01"}, false},
		{[]string{"--uses", "1.5"}, false},
		{[]string{"--uses", "-1"}, false},
		{[]string{"--uses", "2147483648"}, false},
		{[]string{"--payload", long}, true},
		{[]string{"--payload", "caf\xc3\xa9"}, true},
		{[]string{"--payload", "a\tb"}, true},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return linkAnswer(t, "wiki.example.test") })
		r := runMain(t, append([]string{"link", "new", "wiki.example.test", "--control", path}, c.args...)...)
		if r.code != 2 || r.stdout != "" || len(got()) != 0 || strings.Contains(r.stderr, "caf") || strings.Contains(r.stderr, "aaaa") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, sent %d", c.args[0], r.code, r.stdout, r.stderr, len(got()))
		}
		if c.message != strings.HasPrefix(r.stderr, "portal-blue: the payload must be") {
			t.Errorf("%q: stderr %q", c.args[0], r.stderr)
		}
	}
}

// runMainIn is runMain with stdin as standard input.
func runMainIn(t *testing.T, stdin string, args ...string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var out, errb lockedBuffer
	code := MainContext(ctx, args, strings.NewReader(stdin), &out, &errb)
	return result{code: code, stdout: out.String(), stderr: errb.String()}
}

// Proves the review of phase B (SPEC §6, "Making a link"): `link new
// --payload-file` takes the payload from a file, or from standard input
// for "-", so that it is not on the command line where every account on
// the machine can read it: the file's content with one trailing newline
// removed, under the same checks as --payload.
func TestLinkNewPayloadFile(t *testing.T) {
	dir := t.TempDir()
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct {
		what  string
		args  []string
		stdin string
		want  string
	}{
		{"echo into a file", []string{"--payload-file", file("echo", `{"user":"ada"}`+"\n")}, "", `{"user":"ada"}`},
		{"no newline", []string{"--payload-file", file("plain", "ada")}, "", "ada"},
		{"standard input", []string{"--payload-file", "-"}, "from-stdin\n", "from-stdin"},
		{"empty", []string{"--payload-file", file("empty", "")}, "", ""},
		{"the most", []string{"--payload-file", file("most", strings.Repeat("a", 1024)+"\n")}, "", strings.Repeat("a", 1024)},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return linkAnswer(t, "wiki.example.test") })
		r := runMainIn(t, c.stdin, append([]string{"link", "new", "wiki.example.test", "--control", path}, c.args...)...)
		if r.code != 0 {
			t.Fatalf("%s: exit %d: %s", c.what, r.code, r.stderr)
		}
		if g := got(); len(g) != 1 || g[0].Payload != c.want {
			t.Errorf("%s: sent %+v", c.what, g)
		}
	}
	for _, c := range []struct {
		what   string
		args   []string
		stdin  string
		stderr string
	}{
		{"both", []string{"--payload", "a", "--payload-file", file("both", "b")}, "", "usage: " + formsLink + "\n"},
		{"two newlines", []string{"--payload-file", file("two", "a\n\n")}, "", "portal-blue: the payload must be at most 1024 bytes of printable ASCII\n"},
		{"too long", []string{"--payload-file", file("long", strings.Repeat("a", 1025))}, "", "portal-blue: the payload must be at most 1024 bytes of printable ASCII\n"},
		{"far too long", []string{"--payload-file", "-"}, strings.Repeat("a", 1<<20), "portal-blue: the payload must be at most 1024 bytes of printable ASCII\n"},
		{"not ASCII", []string{"--payload-file", file("utf8", "caf\xc3\xa9\n")}, "", "portal-blue: the payload must be at most 1024 bytes of printable ASCII\n"},
		{"missing", []string{"--payload-file", filepath.Join(dir, "missing")}, "", "portal-blue: the payload file cannot be read\n"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return linkAnswer(t, "wiki.example.test") })
		r := runMainIn(t, c.stdin, append([]string{"link", "new", "wiki.example.test", "--control", path}, c.args...)...)
		if r.code != 2 || r.stdout != "" || r.stderr != c.stderr || len(got()) != 0 {
			t.Errorf("%s: exit %d, stdout %q, stderr %q, sent %d", c.what, r.code, r.stdout, r.stderr, len(got()))
		}
	}
}

func refusalBytes(t *testing.T, reason string) []byte {
	t.Helper()
	b, err := (&control.Refusal{Refused: reason}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Proves SPEC §6: the refusals of link new for the options and the limit
// are fixed sentences, exit 1.
func TestLinkNewLimitRefusals(t *testing.T) {
	for _, c := range []struct{ reason, want string }{
		{control.ReasonOptionsNotAllowed, "portal-blue: the service refused the options: --ttl and --session at most 7d, --uses at most 10, --idle at most --session, --payload at most 1024 bytes of printable ASCII not beginning or ending with a space\n"},
		{control.ReasonTooManyLinks, "portal-blue: the portal has the most links it may have; revoke one first\n"},
	} {
		b := refusalBytes(t, c.reason)
		path, _ := stubLinks(t, func(control.Request) []byte { return b })
		r := runMain(t, "link", "new", "wiki.example.test", "--control", path)
		if r.code != 1 || r.stdout != "" || r.stderr != c.want {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", c.reason, r.code, r.stdout, r.stderr)
		}
	}
}

const (
	listID1 = "0123456789abcdef0123456789abcdef"
	listID2 = "1123456789abcdef0123456789abcdef"
	listSes = "fedcba9876543210fedcba9876543210"
)

func listAnswer(t *testing.T) []byte {
	t.Helper()
	b, err := (&control.LinkList{
		Links: []control.LinkInfo{
			{ID: listID1, Made: 1_800_000_000, Expires: 1_800_003_600, UsesLeft: 2, Session: 43200, Idle: 5400},
			{ID: listID2, Made: 1_800_000_000, Expires: 1_800_086_400, UsesLeft: 1, Session: 61, Idle: 61},
		},
		Sessions: []control.SessionInfo{{ID: listSes, Link: listID1, Made: 1_800_000_100, Expires: 1_800_043_300, Last: 1_800_000_160}},
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Proves SPEC §9: `link list` prints a line for each link, then one for
// each session, tab-separated, in the service's order.
func TestLinkListLines(t *testing.T) {
	path, got := stubLinks(t, func(control.Request) []byte { return listAnswer(t) })
	r := runMain(t, "link", "list", "wiki.example.test", "--control", path)
	want := "link\t" + listID1 + "\texpires 2027-01-15T09:00:00Z\tuses-left 2\tsession 12h\tidle 90m\n" +
		"link\t" + listID2 + "\texpires 2027-01-16T08:00:00Z\tuses-left 1\tsession 61s\tidle 61s\n" +
		"session\t" + listSes + "\tlink " + listID1 + "\tmade 2027-01-15T08:01:40Z\texpires 2027-01-15T20:01:40Z\tlast 2027-01-15T08:02:40Z\n"
	if r.code != 0 || r.stdout != want || r.stderr != "" {
		t.Fatalf("exit %d\nstdout %q\nwant   %q\nstderr %q", r.code, r.stdout, want, r.stderr)
	}
	if g := got(); len(g) != 1 || g[0].Kind != control.RequestLinkList || g[0].Name.String() != "wiki.example.test" {
		t.Fatalf("asked %+v", g)
	}
}

// Proves SPEC §9: with nothing to show `link list` prints nothing and
// exits 0; an answer that does not pass the parser prints nothing.
func TestLinkListEmptyAndHostile(t *testing.T) {
	path, _ := stubLinks(t, func(control.Request) []byte { return []byte(`{"links":[],"sessions":[]}`) })
	if r := runMain(t, "link", "list", "wiki.example.test", "--control", path); r.code != 0 || r.stdout != "" || r.stderr != "" {
		t.Fatalf("empty: exit %d, %q, %q", r.code, r.stdout, r.stderr)
	}
	bad := []byte(`{"links":[{"id":"` + listID1 + `\u001b","made":1,"expires":1,"uses_left":1,"session":1,"idle":1}],"sessions":[]}`)
	path, _ = stubLinks(t, func(control.Request) []byte { return bad })
	if r := runMain(t, "link", "list", "wiki.example.test", "--control", path); r.code != 1 || r.stdout != "" || strings.Contains(r.stderr, "\x1b") {
		t.Fatalf("hostile: exit %d, %q, %q", r.code, r.stdout, r.stderr)
	}
}

// Proves SPEC §9: `link revoke` and `link list` take the name and, for
// revoke, exactly one of an identifier and --all; a malformed identifier is
// a usage error; nothing is sent in any of these cases.
func TestLinkListRevokeUsage(t *testing.T) {
	n := "wiki.example.test"
	for _, args := range [][]string{
		{"link", "list"},
		{"link", "list", n, "extra"},
		{"link", "list", n, "--all"},
		{"link", "revoke"},
		{"link", "revoke", n},
		{"link", "revoke", n, "--all", listID1},
		{"link", "revoke", n, listID1, "--all"},
		{"link", "revoke", "--all"},
		{"link", "revoke", n, "SECRET"},
		{"link", "revoke", n, strings.ToUpper(listID1)},
		{"link", "revoke", n, listID1[:31]},
		{"link", "revoke", n, listID1, listID2},
		{"link", "revoke", n, "--ttl", "1h"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		r := runMain(t, append(args, "--control", path)...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || !strings.HasPrefix(r.stderr, "usage: ") || len(got()) != 0 {
			t.Errorf("%q: exit %d, stderr %q, sent %d", args, r.code, r.stderr, len(got()))
		}
	}
	for _, u := range []string{"portal-blue link list <portal>", "portal-blue link revoke <portal> <id>", "portal-blue link revoke <portal> --all"} {
		if !strings.Contains(usageLine, u) {
			t.Errorf("the usage text lacks %q", u)
		}
	}
}

// Proves SPEC §9: `link revoke <name> <id>` and `<name> --all` (the flag
// before or after the name) send the right request and print how many
// sessions ended.
func TestLinkRevoke(t *testing.T) {
	b, _ := (&control.LinkRevoked{Revoked: true, Sessions: 3, Saved: true}).Marshal()
	for _, c := range []struct {
		args []string
		kind control.RequestKind
		id   string
	}{
		{[]string{"wiki.example.test", listID1}, control.RequestLinkRevoke, listID1},
		{[]string{"wiki.example.test", "--all"}, control.RequestLinkRevokeAll, ""},
		{[]string{"--all", "wiki.example.test"}, control.RequestLinkRevokeAll, ""},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return b })
		r := runMain(t, append([]string{"link", "revoke", "--control", path}, c.args...)...)
		g := got()
		if r.code != 0 || r.stdout != "revoked; 3 sessions ended\n" || r.stderr != "" || len(g) != 1 || g[0].Kind != c.kind || g[0].ID != c.id {
			t.Errorf("%q: exit %d, %q, %q, %+v", c.args, r.code, r.stdout, r.stderr, g)
		}
	}
}

// Proves SPEC §6 (item 9 of "The exchange"): a revocation that could not be
// saved is in force, and the command says so and exits 1, with the count on
// standard output.
func TestLinkRevokeNotSaved(t *testing.T) {
	const want = "portal-blue: the revocation is in force now but could not be saved, so a restart of the service would bring the link back\n"
	b, _ := (&control.LinkRevoked{Revoked: true, Sessions: 2, Saved: false}).Marshal()
	path, _ := stubLinks(t, func(control.Request) []byte { return b })
	r := runMain(t, "link", "revoke", "wiki.example.test", "--all", "--control", path)
	if r.code != 1 || r.stdout != "revoked; 2 sessions ended\n" || r.stderr != want {
		t.Fatalf("exit %d, %q, %q", r.code, r.stdout, r.stderr)
	}
	rb := refusalBytes(t, control.ReasonNotSaved)
	path, _ = stubLinks(t, func(control.Request) []byte { return rb })
	r = runMain(t, "link", "revoke", "wiki.example.test", listID1, "--control", path)
	if r.code != 1 || r.stdout != "" || r.stderr != want {
		t.Fatalf("refused: exit %d, %q, %q", r.code, r.stdout, r.stderr)
	}
}

// Proves SPEC §6: for list and revoke, "not allowed" says only that the
// account may not manage links for that name, "no such link" and "not a
// link name in force" have fixed sentences, exit 1, nothing on standard
// output.
func TestLinkListRevokeRefusals(t *testing.T) {
	for _, c := range []struct{ reason, want string }{
		{control.ReasonNotAllowed, "portal-blue: this account may not manage links for that portal\n"},
		{control.ReasonNotLinkName, "portal-blue: that portal does not have link access in force\n"},
		{control.ReasonNoSuchLink, "portal-blue: the portal has no link with that identifier\n"},
		{control.ReasonNotAdmitted, "portal-blue: the service refused: caller not admitted\n"},
	} {
		b := refusalBytes(t, c.reason)
		path, _ := stubLinks(t, func(control.Request) []byte { return b })
		for _, args := range [][]string{
			{"link", "list", "wiki.example.test"},
			{"link", "revoke", "wiki.example.test", listID1},
			{"link", "revoke", "wiki.example.test", "--all"},
		} {
			r := runMain(t, append(args, "--control", path)...)
			if r.code != 1 || r.stdout != "" || r.stderr != c.want {
				t.Errorf("%s %q: exit %d, %q, %q", c.reason, args[1], r.code, r.stdout, r.stderr)
			}
		}
	}
}
