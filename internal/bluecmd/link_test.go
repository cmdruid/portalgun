package bluecmd

import (
	"strings"
	"sync"
	"testing"

	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/names"
)

const (
	stubID    = "0123456789abcdef0123456789abcdef"
	stubToken = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN-_0"
)

// stubPortals is the answer to the names request that stubLinks gives: the
// portals the key and link commands resolve a <portal> against, and the
// zone.
func stubPortals(t *testing.T) []byte {
	t.Helper()
	b, err := (&control.Names{
		Tunnel: control.TunnelUp,
		Names: []control.Name{
			{Name: "api.example.test", Mode: control.ModeKey, Port: 9090, Served: true, Certificate: control.CertificateNone},
			{Name: "wiki.example.test", Mode: control.ModeLink, Port: 8080, Served: true, Certificate: control.CertificateNone},
		},
		Zone: "example.test",
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// stubLinks serves the control socket at a new path with answer for every
// request but names, which it answers with stubPortals, and records the
// requests it was given but names.
func stubLinks(t *testing.T, answer func(control.Request) []byte) (string, func() []control.Request) {
	t.Helper()
	path := sockPath(t)
	var mu sync.Mutex
	var got []control.Request
	s, err := control.Listen(control.Config{Path: path, Handler: func(_ control.Caller, r control.Request) []byte {
		if r.Kind == control.RequestNames {
			return stubPortals(t)
		}
		mu.Lock()
		got = append(got, r)
		mu.Unlock()
		return answer(r)
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return path, func() []control.Request {
		mu.Lock()
		defer mu.Unlock()
		return append([]control.Request{}, got...)
	}
}

func linkAnswer(t *testing.T, host string) []byte {
	t.Helper()
	n, err := names.Parse(host)
	if err != nil {
		t.Fatal(err)
	}
	b, err := (&control.LinkMade{ID: stubID, Link: control.LinkFor(n, stubToken), Expires: 1_800_000_000}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Proves SPEC §6: `portal-blue link new` asks the service for a link for
// the name and prints the link alone on standard output, and its
// identifier and expiry on standard error.
func TestLinkNewPrintsLink(t *testing.T) {
	path, got := stubLinks(t, func(control.Request) []byte { return linkAnswer(t, "wiki.example.test") })
	r := runMain(t, "link", "new", "wiki.example.test", "--control", path)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if r.stdout != "https://wiki.example.test/.portalgun/link?t="+stubToken+"\n" {
		t.Fatalf("stdout %q", r.stdout)
	}
	if !strings.Contains(r.stderr, stubID) || !strings.Contains(r.stderr, "2027-01-15T") {
		t.Fatalf("stderr %q", r.stderr)
	}
	if g := got(); len(g) != 1 || g[0].Kind != control.RequestLinkNew || g[0].Name.String() != "wiki.example.test" {
		t.Fatalf("the service was asked %+v", g)
	}
}

// Proves SPEC §6 and AGENTS.md rule 2: `link new` checks the service's
// answer as hostile input: a link for another name, or in another form,
// is refused and nothing is printed on standard output.
func TestLinkNewHostileAnswer(t *testing.T) {
	for _, answer := range [][]byte{
		linkAnswer(t, "other.example.test"),
		[]byte(`{"id":"` + stubID + `","link":"https://wiki.example.test/.portalgun/link?t=` + stubToken + `\u001b[2J","expires":1}`),
		[]byte(`{"refused":"SECRET \u001b[2J"}`),
	} {
		path, _ := stubLinks(t, func(control.Request) []byte { return answer })
		r := runMain(t, "link", "new", "wiki.example.test", "--control", path)
		if r.code != 1 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || strings.Contains(r.stderr, "\x1b") {
			t.Fatalf("exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
		}
	}
}

func TestLinkNewRefused(t *testing.T) {
	for _, c := range []struct{ reason, want string }{
		// Proves SPEC §6: "not allowed" says only that this account may not manage links for that name.
		{control.ReasonNotAllowed, "portal-blue: this account may not manage links for that portal\n"},
		// Proves SPEC §6: a name that is not a link name in force is said to be so.
		{control.ReasonNotLinkName, "portal-blue: that portal does not have link access in force\n"},
		// Proves SPEC §6: a link that could not be saved was not made, and the command says so.
		{control.ReasonNotSaved, "portal-blue: the service could not save the link, so none was made\n"},
		// Proves SPEC §10: any other refusal is printed as the service's fixed reason.
		{control.ReasonNotAdmitted, "portal-blue: the service refused: caller not admitted\n"},
	} {
		b, _ := (&control.Refusal{Refused: c.reason}).Marshal()
		path, _ := stubLinks(t, func(control.Request) []byte { return b })
		r := runMain(t, "link", "new", "wiki.example.test", "--control", path)
		if r.code != 1 || r.stdout != "" || r.stderr != c.want {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", c.reason, r.code, r.stdout, r.stderr)
		}
	}
}

// Proves SPEC §9: `link new` takes one name and only its own options;
// anything else prints the usage, and a name that is not valid is refused
// without being repeated.
func TestLinkNewUsage(t *testing.T) {
	for _, args := range [][]string{
		{"link"},
		{"link", "SECRET"},
		{"link", "new"},
		{"link", "new", "a.example.test", "b.example.test"},
		{"link", "new", "a.example.test", "--unknown", "1h"},
	} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || !strings.HasPrefix(r.stderr, "usage: ") {
			t.Errorf("%q: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
	r := runMain(t, "link", "new", "SECRET name.example.test", "--control", sockPath(t))
	if r.code != 1 || strings.Contains(r.stderr, "SECRET") {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if !strings.Contains(usageLine, "portal-blue link new <portal>") {
		t.Fatal("the usage text lacks link new")
	}
}
