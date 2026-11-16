package bluecmd

import (
	"strings"
	"sync"
	"testing"

	"github.com/cmdruid/portalgun/internal/control"
)

func resolveList() []control.Name {
	return []control.Name{
		{Name: "api.example.test", Mode: control.ModeKey, Socket: "/run/sheepdog/sheepdog", Certificate: control.CertificateNone},
		{Name: "app.example.test", Mode: control.ModeLinkKey, Port: 8080, Certificate: control.CertificateNone},
		{Name: "app.example.test.evil", Mode: control.ModeLink, Port: 9090, Certificate: control.CertificateNone},
		{Name: "wiki.example.test", Mode: control.ModeLink, Port: 8081, Certificate: control.CertificateNone},
		{Name: "wiki2.example.test", Mode: control.ModeLink, Socket: "/run/wikisock", Certificate: control.CertificateNone},
	}
}

// Proves SPEC §9 ("Proposed for phase L"): <portal> is a full name; or a
// prefix of exactly one name; or the name of the socket or the port that
// exactly one name leads to; the exact full name wins over any prefix; a
// short form that matches two names, or none, is one miss, which is the
// same for both and tells nothing of which (L-22).
func TestResolvePortal(t *testing.T) {
	for _, tc := range []struct {
		what     string
		arg      string
		fullOnly bool
		want     string
		short    bool
	}{
		{"the full name", "wiki.example.test", false, "wiki.example.test", false},
		// Proves SPEC §9 ("Proposed for phase L"): an exact full name beats a prefix match: "wiki.example.test" is a prefix of no other name here, "app.example.test" is one of "app.example.test.evil".
		{"the exact full name beats a prefix", "app.example.test", false, "app.example.test", false},
		{"a prefix of one", "api", false, "api.example.test", true},
		{"a longer prefix of one", "wiki.", false, "wiki.example.test", true},
		{"a prefix of two", "app", false, "", false},
		{"a prefix of two by a dot", "wiki", false, "", false},
		{"the name of a socket", "sheepdog", false, "api.example.test", true},
		{"the port", "8080", false, "app.example.test", true},
		{"the other port", "8081", false, "wiki.example.test", true},
		{"a port no name leads to", "7777", false, "", false},
		{"a socket no name leads to", "nosock", false, "", false},
		{"a prefix, only when the socket's name is not one", "wikisock", false, "wiki2.example.test", true},
		{"nothing", "", false, "", false},
		{"no name starts so", "zzz", false, "", false},
		{"a name that is not in the answer", "secret.example.test", false, "", false},
		{"a longer name than any", "wiki.example.test.", false, "", false},
		{"too long", strings.Repeat("a", 300), false, "", false},
		{"full only: the full name", "wiki.example.test", true, "wiki.example.test", false},
		// Proves SPEC §9 ("Proposed for phase L"): revoke --all takes a full name only, so a short form is refused.
		{"full only: a prefix", "wiki.", true, "", false},
		{"full only: a socket", "sheepdog", true, "", false},
		{"full only: a port", "8080", true, "", false},
	} {
		full, short, ok := resolvePortal(tc.arg, resolveList(), tc.fullOnly)
		if ok != (tc.want != "") || full != tc.want || short != tc.short {
			t.Errorf("%s: resolvePortal(%q) = %q, %v, %v; want %q, %v", tc.what, tc.arg, full, short, ok, tc.want, tc.short)
		}
	}
	// A name the answer to this caller does not hold is never matched, whatever it is.
	if _, _, ok := resolvePortal("hidden.example.test", resolveList(), false); ok {
		t.Error("matched a name that is not in the answer")
	}
	if _, _, ok := resolvePortal("wiki.example.test", nil, false); ok {
		t.Error("matched in an empty answer")
	}
}

// resolveStub serves the portals of resolveList and records what else it
// is asked.
func resolveStub(t *testing.T, list []control.Name, answer func(control.Request) []byte) (string, func() []control.Request) {
	t.Helper()
	path := sockPath(t)
	var mu sync.Mutex
	var got []control.Request
	n, err := (&control.Names{Tunnel: control.TunnelUp, Names: list}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s, err := control.Listen(control.Config{Path: path, Handler: func(_ control.Caller, r control.Request) []byte {
		if r.Kind == control.RequestNames {
			return n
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

func sortedList() []control.Name {
	// The answer's names are strictly ascending and valid.
	return []control.Name{
		{Name: "api.example.test", Mode: control.ModeKey, Socket: "/run/sheepdog/sheepdog", Certificate: control.CertificateNone},
		{Name: "app.example.test", Mode: control.ModeLinkKey, Port: 8080, Certificate: control.CertificateNone},
		{Name: "wiki.example.test", Mode: control.ModeLink, Port: 8081, Certificate: control.CertificateNone},
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the key and link commands act on
// the portal a short form resolves to and print its full name on standard
// error before acting, and none when the full name was given (L-22).
func TestShortFormsAreResolvedAndPrinted(t *testing.T) {
	for _, tc := range []struct {
		arg       string
		name      string
		announced bool
	}{
		{"wiki.example.test", "wiki.example.test", false},
		{"wiki", "wiki.example.test", true},
		{"8081", "wiki.example.test", true},
		{"sheepdog", "api.example.test", true},
		{"api", "api.example.test", true},
	} {
		for _, cmd := range [][]string{{"key", "list"}, {"link", "list"}} {
			list := &control.KeyList{Keys: []control.KeyInfo{}}
			answer := func(control.Request) []byte { b, _ := list.Marshal(); return b }
			if cmd[0] == "link" {
				ll := &control.LinkList{Links: []control.LinkInfo{}, Sessions: []control.SessionInfo{}}
				answer = func(control.Request) []byte { b, _ := ll.Marshal(); return b }
			}
			path, got := resolveStub(t, sortedList(), answer)
			r := runMain(t, append(append([]string{}, cmd...), tc.arg, "--control", path)...)
			if r.code != 0 {
				t.Fatalf("%v %q: exit %d: %s", cmd, tc.arg, r.code, r.stderr)
			}
			if g := got(); len(g) != 1 || g[0].Name.String() != tc.name {
				t.Fatalf("%v %q: sent %+v", cmd, tc.arg, g)
			}
			if has := strings.Contains(r.stderr, tc.name); has != tc.announced {
				t.Errorf("%v %q: the resolved name on standard error is %v, want %v: %q", cmd, tc.arg, has, tc.announced, r.stderr)
			}
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): a short form that matches two
// names, and one that matches none, are the one fixed refusal: it does not
// repeat the input, does not say which it was, and nothing is sent but the
// request for the portals (L-22).
func TestShortFormMissesAreOneRefusal(t *testing.T) {
	want := "portal-blue: " + portalMiss + "\n"
	id := "0123456789abcdef0123456789abcdef"
	for _, args := range [][]string{
		{"key", "new", "ap"},
		{"key", "list", "SECRETnone"},
		{"key", "revoke", "a", id},
		{"link", "new", "a"},
		{"link", "list", "9999"},
		{"link", "revoke", "SECRET", id},
		{"key", "new", "hidden.example.test"},
	} {
		path, got := resolveStub(t, sortedList(), func(control.Request) []byte { return nil })
		r := runMain(t, append(args, "--control", path)...)
		if r.code != 1 || r.stdout != "" || r.stderr != want || len(got()) != 0 || strings.Contains(r.stderr, "SECRET") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, sent %d", args, r.code, r.stdout, r.stderr, len(got()))
		}
	}
	if strings.ContainsAny(portalMiss, "<>") {
		t.Fatal("the refusal looks like it repeats an argument")
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `key revoke <portal> --all` and
// `link revoke <portal> --all` take a full name only: a short form is the
// fixed refusal, and the full name works; with an identifier a short form
// is accepted (L-22).
func TestRevokeAllTakesAFullNameOnly(t *testing.T) {
	kr, _ := (&control.KeysRevoked{Revoked: 2, Saved: true}).Marshal()
	lr, _ := (&control.LinkRevoked{Revoked: true, Sessions: 1, Saved: true}).Marshal()
	id := "0123456789abcdef0123456789abcdef"
	for _, cmd := range []struct {
		word string
		ans  []byte
	}{{"key", kr}, {"link", lr}} {
		for _, short := range []string{"wiki", "8081", "wiki."} {
			path, got := resolveStub(t, sortedList(), func(control.Request) []byte { return cmd.ans })
			r := runMain(t, cmd.word, "revoke", short, "--all", "--control", path)
			if r.code != 1 || r.stdout != "" || r.stderr != "portal-blue: "+portalMiss+"\n" || len(got()) != 0 {
				t.Errorf("%s %q --all: exit %d, %q, %q, sent %d", cmd.word, short, r.code, r.stdout, r.stderr, len(got()))
			}
		}
		path, got := resolveStub(t, sortedList(), func(control.Request) []byte { return cmd.ans })
		if r := runMain(t, cmd.word, "revoke", "wiki.example.test", "--all", "--control", path); r.code != 0 || len(got()) != 1 {
			t.Errorf("%s the full name --all: exit %d, %q, sent %d", cmd.word, r.code, r.stderr, len(got()))
		}
		path, got = resolveStub(t, sortedList(), func(control.Request) []byte { return cmd.ans })
		if r := runMain(t, cmd.word, "revoke", "wiki", id, "--control", path); r.code != 0 || len(got()) != 1 || !strings.Contains(r.stderr, "wiki.example.test") {
			t.Errorf("%s a short form with an identifier: exit %d, %q, sent %d", cmd.word, r.code, r.stderr, len(got()))
		}
	}
}
