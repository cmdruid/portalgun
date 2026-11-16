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

// Proves SPEC §6 and §9: `register` sends the name, port and mode, prints
// the request on standard output and, on standard error, that the admin
// must approve it and that it lapses in seven days; the flags may come
// before or after the name.
func TestRegisterCommand(t *testing.T) {
	for _, args := range [][]string{
		{"register", "a.example.test", "--port", "8080", "--mode", "link"},
		{"register", "--port", "8080", "--mode", "link", "a.example.test"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return registeredAnswer(t) })
		r := runMain(t, append(args, "--socket", path)...)
		if r.code != 0 || r.stdout != "requested a.example.test: "+registerID+"\n" || r.stderr != registerPending+"\n" {
			t.Fatalf("%q: exit %d, %q, %q", args, r.code, r.stdout, r.stderr)
		}
		g := got()
		if len(g) != 1 || g[0].Kind != control.RequestRegister || g[0].Name.String() != "a.example.test" || g[0].Port != 8080 || g[0].Mode != "link" {
			t.Fatalf("sent %+v", g)
		}
	}
	if !strings.Contains(registerPending, "admin must approve") || !strings.Contains(registerPending, "seven days") {
		t.Fatal("the line on standard error does not say what it must")
	}
}

// Proves SPEC §6 and §9: `register --cancel <name>` sends the withdrawal
// and prints that the request was withdrawn.
func TestRegisterCancelCommand(t *testing.T) {
	b, _ := (&control.Cancelled{Cancelled: true}).Marshal()
	path, got := stubLinks(t, func(control.Request) []byte { return b })
	r := runMain(t, "register", "--cancel", "a.example.test", "--socket", path)
	if r.code != 0 || r.stdout != "request for a.example.test withdrawn\n" || r.stderr != "" {
		t.Fatalf("exit %d, %q, %q", r.code, r.stdout, r.stderr)
	}
	if g := got(); len(g) != 1 || g[0].Kind != control.RequestRegisterCancel || g[0].Name.String() != "a.example.test" {
		t.Fatalf("sent %+v", g)
	}
}

// Proves SPEC §6 (Proposed item 10) and §9: --port and --mode must both be
// given to ask, and neither with --cancel; a port or mode outside what a
// request carries is a usage error; nothing is sent.
func TestRegisterUsage(t *testing.T) {
	n := "a.example.test"
	for _, args := range [][]string{
		{"register"},
		{"register", n},
		{"register", n, "--port", "8080"},
		{"register", n, "--mode", "link"},
		{"register", n, "--port", "8080", "--mode", "static"},
		{"register", n, "--port", "8080", "--mode", "Link"},
		{"register", n, "--port", "0", "--mode", "link"},
		{"register", n, "--port", "65536", "--mode", "link"},
		{"register", n, "--port", "08080", "--mode", "link"},
		{"register", n, "--port", "-1", "--mode", "link"},
		{"register", n, "--port", "SECRET", "--mode", "link"},
		{"register", n, n, "--port", "8080", "--mode", "link"},
		{"register", "--cancel"},
		{"register", "--cancel", n, "--port", "8080"},
		{"register", "--cancel", n, "--mode", "link"},
		{"register", "--cancel", n, n},
		{"register", n, "--port", "8080", "--mode", "link", "--ttl", "1h"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		r := runMain(t, append(args, "--socket", path)...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || !strings.HasPrefix(r.stderr, "usage: ") || len(got()) != 0 {
			t.Errorf("%q: exit %d, stderr %q, sent %d", args, r.code, r.stderr, len(got()))
		}
	}
	for _, u := range []string{"portal-blue register <name> --port <port> --mode <open|link>", "portal-blue register --cancel <name>"} {
		if !strings.Contains(usageLine, u) {
			t.Errorf("the usage text lacks %q", u)
		}
	}
	// Proves SPEC §9: a name that is not valid is refused before anything is sent, and not repeated.
	path, got := stubLinks(t, func(control.Request) []byte { return nil })
	r := runMain(t, "register", "SECRET..test", "--port", "8080", "--mode", "open", "--socket", path)
	if r.code != 1 || r.stderr != "portal-blue: the name is not a valid name\n" || len(got()) != 0 {
		t.Fatalf("bad name: exit %d, %q", r.code, r.stderr)
	}
}

// Proves SPEC §6 and §9: each refusal of `register` and `register
// --cancel` is a fixed sentence, exit 1, nothing on standard output; "port
// not yours" says plainly that only the account whose service listens on
// the port can ask.
func TestRegisterRefusals(t *testing.T) {
	for _, c := range []struct {
		reason string
		cancel bool
		want   string
	}{
		{control.ReasonPortNotYours, false, "portal-blue: " + registerPortNotMe + "\n"},
		{control.ReasonNotAllowed, false, "portal-blue: this account may not ask for a name: root, nobody, the service's own account and an account without exactly one entry in the account file cannot\n"},
		{control.ReasonPortNotAllowed, false, "portal-blue: the port must be from 1024 to 65535: a privileged port cannot be asked for\n"},
		{control.ReasonNameNotAllowed, false, "portal-blue: that name cannot be asked for: it must be one label directly under this machine's zone, or for the wildcard's account one label under the wildcard, not reserved, and not a name the machine already has\n"},
		{control.ReasonNameAskedFor, false, "portal-blue: that name has already been asked for, and the request is pending\n"},
		{control.ReasonTooManyRequests, false, "portal-blue: too many requests are pending: at most four for an account and sixteen in all\n"},
		{control.ReasonNotSaved, false, "portal-blue: the service could not save the request, so none was made\n"},
		{control.ReasonNoSuchRequest, true, "portal-blue: this account has no pending request for that name\n"},
		{control.ReasonNotSaved, true, "portal-blue: the service could not save the withdrawal, so the request is still pending\n"},
		{control.ReasonNotAdmitted, false, "portal-blue: the service refused: caller not admitted\n"},
	} {
		b := refusalBytes(t, c.reason)
		path, _ := stubLinks(t, func(control.Request) []byte { return b })
		args := []string{"register", "a.example.test", "--port", "8080", "--mode", "open", "--socket", path}
		if c.cancel {
			args = []string{"register", "--cancel", "a.example.test", "--socket", path}
		}
		r := runMain(t, args...)
		if r.code != 1 || r.stdout != "" || r.stderr != c.want {
			t.Errorf("%s: exit %d, %q, %q", c.reason, r.code, r.stdout, r.stderr)
		}
	}
	if !strings.Contains(registerPortNotMe, "only the account whose service takes connections on that port can ask for a name for it") {
		t.Fatal("the sentence for a port not the caller's does not say who may ask")
	}
	// Proves SPEC §10: an answer of the wrong kind is not taken for success.
	path, _ := stubLinks(t, func(control.Request) []byte { return []byte(`{"cancelled":true}`) })
	if r := runMain(t, "register", "a.example.test", "--port", "8080", "--mode", "open", "--socket", path); r.code != 1 || r.stdout != "" {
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
