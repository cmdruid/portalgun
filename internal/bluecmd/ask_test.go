package bluecmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
)

const registerID = "0123456789abcdef0123456789abcdef"

func registeredAnswer(t *testing.T) []byte {
	t.Helper()
	b, err := (&control.Registered{Registered: registerID}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Proves SPEC §9 ("Proposed for phase L"): `ask --name <label> --to port:<n>
// --access public|link` takes the zone from the service's answer to
// `portals`, sends the one-label name, the port and the mode (public is
// open), prints the request on standard output and, on standard error, that
// the admin must approve it and that it lapses in seven days (L-21).
func TestAskCommand(t *testing.T) {
	for _, c := range []struct {
		args []string
		name string
		mode string
	}{
		{[]string{"--name", "a", "--to", "port:8080", "--access", "link"}, "a.example.test", "link"},
		{[]string{"--access", "public", "--to", "port:8080", "--name", "a"}, "a.example.test", "open"},
		// Proves SPEC §9 ("Proposed for phase L"): two labels ask for a portal under the wildcard (L-21).
		{[]string{"--name", "a.w", "--to", "port:8080", "--access", "public"}, "a.w.example.test", "open"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return registeredAnswer(t) })
		r := runMain(t, append([]string{"ask"}, append(c.args, "--control", path)...)...)
		if r.code != 0 || r.stdout != "requested "+c.name+": "+registerID+"\n" || r.stderr != registerPending+"\n" {
			t.Fatalf("%q: exit %d, %q, %q", c.args, r.code, r.stdout, r.stderr)
		}
		g := got()
		if len(g) != 1 || g[0].Kind != control.RequestRegister || g[0].Name.String() != c.name || g[0].Port != 8080 || g[0].Mode != c.mode {
			t.Fatalf("sent %+v", g)
		}
	}
	if !strings.Contains(registerPending, "admin must approve") || !strings.Contains(registerPending, "seven days") {
		t.Fatal("the line on standard error does not say what it must")
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `ask --cancel <label>` takes the
// same one or two labels, sends the withdrawal and prints that the request
// was withdrawn (L-21).
func TestAskCancelCommand(t *testing.T) {
	b, _ := (&control.Cancelled{Cancelled: true}).Marshal()
	for _, c := range []struct{ label, name string }{{"a", "a.example.test"}, {"a.w", "a.w.example.test"}} {
		path, got := stubLinks(t, func(control.Request) []byte { return b })
		r := runMain(t, "ask", "--cancel", c.label, "--control", path)
		if r.code != 0 || r.stdout != "request for "+c.name+" withdrawn\n" || r.stderr != "" {
			t.Fatalf("exit %d, %q, %q", r.code, r.stdout, r.stderr)
		}
		if g := got(); len(g) != 1 || g[0].Kind != control.RequestRegisterCancel || g[0].Name.String() != c.name {
			t.Fatalf("sent %+v", g)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): three labels are refused, as is
// `--to socket:` and `--access key` or `link+key`, in fixed words that do
// not repeat the input, and nothing is sent; a service whose answer to
// `portals` has no zone gets the fixed refusal that says to restart
// portal-blue (L-21).
func TestAskRefusedInFixedWords(t *testing.T) {
	for _, c := range []struct {
		what string
		args []string
		want string
	}{
		{"three labels", []string{"--name", "SECRETa.b.c", "--to", "port:8080", "--access", "link"}, "portal-blue: " + askTooManyLabels + "\n"},
		{"three labels, cancel", []string{"--cancel", "SECRETa.b.c"}, "portal-blue: " + askTooManyLabels + "\n"},
		{"empty label", []string{"--name", "a.", "--to", "port:8080", "--access", "link"}, "portal-blue: " + askTooManyLabels + "\n"},
		{"to a socket", []string{"--name", "a", "--to", "socket:SECRET", "--access", "link"}, "portal-blue: " + askNotThisWay + "\n"},
		{"access key", []string{"--name", "a", "--to", "port:8080", "--access", "key"}, "portal-blue: " + askNotThisWay + "\n"},
		{"access link+key", []string{"--name", "a", "--to", "port:8080", "--access", "link+key"}, "portal-blue: " + askNotThisWay + "\n"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		r := runMain(t, append([]string{"ask"}, append(c.args, "--control", path)...)...)
		if r.code != 1 || r.stdout != "" || r.stderr != c.want || strings.Contains(r.stderr, "SECRET") || len(got()) != 0 {
			t.Errorf("%s: exit %d, %q, %q, sent %d", c.what, r.code, r.stdout, r.stderr, len(got()))
		}
	}
	// No zone in the answer: an older daemon.
	old, _ := (&control.Names{Tunnel: control.TunnelUp, Names: []control.Name{}}).Marshal()
	path := sockPath(t)
	var sent []control.RequestKind
	s, err := control.Listen(control.Config{Path: path, Handler: func(_ control.Caller, r control.Request) []byte {
		sent = append(sent, r.Kind)
		return old
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := runMain(t, "ask", "--name", "a", "--to", "port:8080", "--access", "link", "--control", path)
	if r.code != 1 || r.stdout != "" || r.stderr != "portal-blue: "+askRestart+"\n" || !strings.Contains(askRestart, "restart portal-blue") {
		t.Fatalf("no zone: exit %d, %q, %q", r.code, r.stdout, r.stderr)
	}
	if len(sent) != 1 || sent[0] != control.RequestNames {
		t.Fatalf("sent %v; want only the names request", sent)
	}
}

// Proves SPEC §9 ("Proposed for phase L") and §6: askPortal makes the
// name from the label or labels and the zone, and nothing else (L-21).
func TestAskPortal(t *testing.T) {
	for _, c := range []struct {
		arg, zone, want string
	}{
		{"a", "example.test", "a.example.test"},
		{"a.w", "example.test", "a.w.example.test"},
		{"a.b.c", "example.test", ""},
		{"", "example.test", ""},
		{"a", "", ""},
		{"A", "example.test", ""},
		{"a b", "example.test", ""},
		{"-a", "example.test", ""},
	} {
		n, ok := askPortal(c.arg, c.zone)
		if ok != (c.want != "") || (ok && n.String() != c.want) {
			t.Errorf("askPortal(%q, %q) = %q, %v; want %q", c.arg, c.zone, n.String(), ok, c.want)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the old forms of `ask`, the old
// words `--port` and `--mode`, `open` as an access, a missing flag, and
// extra arguments are usage errors, and nothing is sent (L-20, L-21).
func TestAskUsage(t *testing.T) {
	for _, args := range [][]string{
		{"ask"},
		{"ask", "a"},
		{"ask", "--name", "a"},
		{"ask", "--name", "a", "--to", "port:8080"},
		{"ask", "--name", "a", "--access", "link"},
		{"ask", "--to", "port:8080", "--access", "link"},
		{"ask", "--name", "a", "--port", "8080", "--access", "link"},
		{"ask", "--name", "a", "--to", "port:8080", "--mode", "link"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "open"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link,key"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "Link"},
		{"ask", "--name", "a", "--to", "8080", "--access", "link"},
		{"ask", "--name", "a", "--to", "port:0", "--access", "link"},
		{"ask", "--name", "a", "--to", "port:65536", "--access", "link"},
		{"ask", "--name", "a", "--to", "port:08080", "--access", "link"},
		{"ask", "--name", "a", "--to", "port:-1", "--access", "link"},
		{"ask", "--name", "a", "--to", "port:SECRET", "--access", "link"},
		{"ask", "--name", "a", "--to", "tcp:8080", "--access", "link"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link", "a"},
		{"ask", "--cancel"},
		{"ask", "--cancel", "a", "--to", "port:8080"},
		{"ask", "--cancel", "a", "--access", "link"},
		{"ask", "--cancel", "a", "--name", "a"},
		{"ask", "--cancel", "a", "a"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link", "--ttl", "1h"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link", "--socket", "x"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		r := runMain(t, append(args, "--control", path)...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || r.stderr != "usage: "+formsAsk+"\n" || len(got()) != 0 {
			t.Errorf("%q: exit %d, stderr %q, sent %d", args, r.code, r.stderr, len(got()))
		}
	}
	for _, u := range []string{"portal-blue ask --name <label>[.<wildcard-label>] --to port:<n> --access public|link", "portal-blue ask --cancel <label>"} {
		if !strings.Contains(usageLine, u) {
			t.Errorf("the usage text lacks %q", u)
		}
	}
}

// Proves SPEC §6 and §9: each refusal of `ask` and `ask --cancel` is a
// fixed sentence, exit 1, nothing on standard output; "port not yours" says
// plainly that only the account whose service listens on the port can ask.
func TestAskRefusals(t *testing.T) {
	for _, c := range []struct {
		reason string
		cancel bool
		want   string
	}{
		{control.ReasonPortNotYours, false, "portal-blue: " + registerPortNotMe + "\n"},
		{control.ReasonNotAllowed, false, "portal-blue: this account may not ask for a portal: root, nobody, the service's own account and an account without exactly one entry in the account file cannot\n"},
		{control.ReasonPortNotAllowed, false, "portal-blue: the port must be from 1024 to 65535: a privileged port cannot be asked for\n"},
		{control.ReasonNameNotAllowed, false, "portal-blue: that portal cannot be asked for: it must be one label directly under this machine's zone, or for the wildcard's account one label under the wildcard, not reserved, and not a portal the machine already has\n"},
		{control.ReasonNameAskedFor, false, "portal-blue: that portal has already been asked for, and the request is pending\n"},
		{control.ReasonTooManyRequests, false, "portal-blue: too many requests are pending: at most four for an account and sixteen in all\n"},
		{control.ReasonNotSaved, false, "portal-blue: the service could not save the request, so none was made\n"},
		{control.ReasonNoSuchRequest, true, "portal-blue: this account has no pending request for that portal\n"},
		{control.ReasonNotSaved, true, "portal-blue: the service could not save the withdrawal, so the request is still pending\n"},
		{control.ReasonNotAdmitted, false, "portal-blue: the service refused: caller not admitted\n"},
	} {
		b := refusalBytes(t, c.reason)
		path, _ := stubLinks(t, func(control.Request) []byte { return b })
		args := []string{"ask", "--name", "a", "--to", "port:8080", "--access", "public", "--control", path}
		if c.cancel {
			args = []string{"ask", "--cancel", "a", "--control", path}
		}
		r := runMain(t, args...)
		if r.code != 1 || r.stdout != "" || r.stderr != c.want {
			t.Errorf("%s: exit %d, %q, %q", c.reason, r.code, r.stdout, r.stderr)
		}
	}
	if !strings.Contains(registerPortNotMe, "only the account whose service takes connections on that port can ask for a portal for it") {
		t.Fatal("the sentence for a port not the caller's does not say who may ask")
	}
	// Proves SPEC §10: an answer of the wrong kind is not taken for success.
	path, _ := stubLinks(t, func(control.Request) []byte { return []byte(`{"cancelled":true}`) })
	if r := runMain(t, "ask", "--name", "a", "--to", "port:8080", "--access", "public", "--control", path); r.code != 1 || r.stdout != "" {
		t.Fatalf("a wrong answer: exit %d, %q", r.code, r.stdout)
	}
}

func TestRequestRefusalFor(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		// Proves SPEC §6: a caller that may not ask is told only "not allowed".
		{blue.ErrRequestNotAllowed, control.ReasonNotAllowed},
		// Proves SPEC §6: a name not valid for the machine is "name not allowed".
		{blue.ErrRequestName, control.ReasonNameNotAllowed},
		// Proves SPEC §6: a privileged port is "port not allowed".
		{blue.ErrRequestPort, control.ReasonPortNotAllowed},
		// Proves SPEC §6: a port whose connection the caller's socket does not take is "port not yours".
		{blue.ErrPortNotYours, control.ReasonPortNotYours},
		// Proves SPEC §6: a name already asked for is "name already asked for".
		{blue.ErrNameAskedFor, control.ReasonNameAskedFor},
		// Proves SPEC §6: over either limit is "too many requests".
		{blue.ErrTooManyRequests, control.ReasonTooManyRequests},
		// Proves SPEC §6: a request not saved is "could not be saved".
		{blue.ErrRequestNotSaved, control.ReasonNotSaved},
		// Proves SPEC §6: a withdrawal of no request of the caller's is "no such request".
		{blue.ErrNoSuchRequest, control.ReasonNoSuchRequest},
		// Proves SPEC §10: a mode blue does not know is a request not understood.
		{blue.ErrRequestMode, control.ReasonNotUnderstood},
	} {
		got, err := control.ParseRefusal(requestRefusalFor(c.err))
		if err != nil || got.Refused != c.want {
			t.Errorf("%v: %v %v; want %q", c.err, got, err, c.want)
		}
	}
	// Proves SPEC §10: an error blue does not name gets no answer, never its text.
	if requestRefusalFor(errors.New("SECRET")) != nil {
		t.Fatal("an unknown error was answered")
	}
}
