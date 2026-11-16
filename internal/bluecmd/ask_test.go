package bluecmd

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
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

func mustName(t *testing.T, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// wantRequest is the request the service parses from the bytes
// control.RegisterRequestFor writes: what `ask` must send.
func wantRequest(t *testing.T, n names.Name, port int, socket, mode string, route *grant.Route) control.Request {
	t.Helper()
	r, err := control.ParseRequest(control.RegisterRequestFor(n, port, socket, mode, route))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Proves SPEC §6 ("Proposed for phase M"): `--route` is the methods joined
// by commas before the first colon and the path after it; both are needed.
func TestParseRoute(t *testing.T) {
	for _, c := range []struct {
		in      string
		methods []string
		path    string
		ok      bool
	}{
		{"GET:/x", []string{"GET"}, "/x", true},
		{"GET,POST:/x", []string{"GET", "POST"}, "/x", true},
		{"POST:/a:b", []string{"POST"}, "/a:b", true},
		{"GET:x", []string{"GET"}, "x", true},
		{"", nil, "", false},
		{"GET", nil, "", false},
		{"GET:", nil, "", false},
		{":/x", nil, "", false},
		{"/x", nil, "", false},
	} {
		m, p, ok := parseRoute(c.in)
		if ok != c.ok || p != c.path || !reflect.DeepEqual(m, c.methods) {
			t.Errorf("parseRoute(%q) = %q, %q, %v", c.in, m, p, ok)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the route that `ask` sends has
// its methods in order, none twice, and passes the one rule of
// grant.CheckRoute; a route the service would refuse is refused first.
func TestAskRoute(t *testing.T) {
	for _, c := range []struct {
		in   string
		body int64
		want *grant.Route
	}{
		{"POST,GET:/x", 5, &grant.Route{Path: "/x", Methods: []string{"GET", "POST"}, MaxBody: 5}},
		{"GET,GET:/x", 0, &grant.Route{Path: "/x", Methods: []string{"GET"}}},
		{"get:/x", 1, nil},
		{"FETCH:/x", 1, nil},
		{"GET:x", 1, nil},
		{"GET:/x", grant.MaxRouteBody + 1, nil},
	} {
		got, ok := askRoute(c.in, c.body, grant.ModeKey)
		if ok != (c.want != nil) || !reflect.DeepEqual(got, c.want) {
			t.Errorf("askRoute(%q, %d) = %+v, %v", c.in, c.body, got, ok)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): `ask` takes the port or socket,
// the access, an optional name, and for key access the route and body
// limit, and sends exactly what control.RegisterRequestFor writes for them;
// without --name the request carries no name; the body limit is one
// mebibyte unless given (C-5). It prints the request and the next step.
func TestAskCommand(t *testing.T) {
	get := &grant.Route{Path: "/hook", Methods: []string{"GET", "POST"}, MaxBody: defaultMaxBody}
	big := &grant.Route{Path: "/hook", Methods: []string{"GET"}, MaxBody: 4096}
	a, w := mustName(t, "a.example.test"), mustName(t, "a.w.example.test")
	for _, c := range []struct {
		args   []string
		stdout string
		want   control.Request
	}{
		{[]string{"--name", "a", "--to", "port:8080", "--access", "link"}, "requested a.example.test: ", wantRequest(t, a, 8080, "", "link", nil)},
		{[]string{"--access", "public", "--to", "port:8080", "--name", "a"}, "requested a.example.test: ", wantRequest(t, a, 8080, "", "open", nil)},
		{[]string{"--name", "a.w", "--to", "port:8080", "--access", "public"}, "requested a.w.example.test: ", wantRequest(t, w, 8080, "", "open", nil)},
		{[]string{"--name", "a", "--to", "socket:notes", "--access", "link"}, "requested a.example.test: ", wantRequest(t, a, 0, "notes", "link", nil)},
		{[]string{"--to", "port:8080", "--access", "link"}, "requested an unlisted portal: ", wantRequest(t, names.Name{}, 8080, "", "link", nil)},
		{[]string{"--to", "socket:notes-api", "--access", "key", "--route", "POST,GET:/hook"}, "requested an unlisted portal: ", wantRequest(t, names.Name{}, 0, "notes-api", "key", get)},
		{[]string{"--name", "a", "--to", "port:2000", "--access", "link+key", "--route", "GET:/hook", "--max-body", "4096"}, "requested a.example.test: ", wantRequest(t, a, 2000, "", "link,key", big)},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return registeredAnswer(t) })
		r := runMain(t, append([]string{"ask"}, append(c.args, "--control", path)...)...)
		next := "the admin must approve this request before the portal is served: the admin sees it with `portalgun requests` and approves it with `portalgun approve <machine>/01234567`; it lapses in seven days unless approved or withdrawn first\n"
		if r.code != 0 || r.stdout != c.stdout+registerID+"\n" || r.stderr != next {
			t.Fatalf("%q: exit %d, %q, %q", c.args, r.code, r.stdout, r.stderr)
		}
		if g := got(); len(g) != 1 || !reflect.DeepEqual(g[0], c.want) {
			t.Fatalf("%q: sent %+v; want %+v", c.args, g, c.want)
		}
	}
	// The bytes for a named, port-and-mode request are as they were.
	if string(control.RegisterRequestFor(a, 8080, "", "link", nil)) != string(control.RegisterRequest(a, 8080, "link")) {
		t.Fatal("a plain request changed its bytes")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal that asks
// for no name does not need the service's zone: only the request is sent.
func TestAskUnlistedSendsOnlyTheRequest(t *testing.T) {
	path, got := stubLinks(t, func(control.Request) []byte { return registeredAnswer(t) })
	if r := runMain(t, "ask", "--to", "port:8080", "--access", "link", "--control", path); r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if g := got(); len(g) != 1 || g[0].Kind != control.RequestRegister || g[0].Name != (names.Name{}) {
		t.Fatalf("sent %+v", g)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): each local refusal of `ask`
// (unlisted public access, a route missing or unwanted or invalid, a bad
// --to, a bad --max-body, a bad --cancel value) is a fixed text, exit 2,
// that does not repeat the input, and nothing is sent.
func TestAskLocalRefusals(t *testing.T) {
	for _, c := range []struct {
		what string
		args []string
		want string
	}{
		{"unlisted public", []string{"--to", "port:8080", "--access", "public"}, askUnlistedPublic},
		{"key without route", []string{"--to", "port:8080", "--access", "key"}, askRouteNeeded},
		{"link+key without route", []string{"--name", "a", "--to", "port:8080", "--access", "link+key", "--max-body", "5"}, askRouteNeeded},
		{"route with link", []string{"--name", "a", "--to", "port:8080", "--access", "link", "--route", "GET:/SECRET"}, askRouteUnwanted},
		{"route with public", []string{"--name", "a", "--to", "port:8080", "--access", "public", "--route", "GET:/SECRET"}, askRouteUnwanted},
		{"max-body with link", []string{"--name", "a", "--to", "port:8080", "--access", "link", "--max-body", "5"}, askRouteUnwanted},
		{"route without colon", []string{"--to", "port:8080", "--access", "key", "--route", "GETSECRET"}, askRouteBad},
		{"route lower-case method", []string{"--to", "port:8080", "--access", "key", "--route", "get:/SECRET"}, askRouteBad},
		{"route path without slash", []string{"--to", "port:8080", "--access", "key", "--route", "GET:SECRET"}, askRouteBad},
		{"to without kind", []string{"--to", "8080SECRET", "--access", "link"}, askBadTo},
		{"to port 0", []string{"--to", "port:0", "--access", "link"}, askBadTo},
		{"to a privileged port", []string{"--to", "port:80", "--access", "link"}, askBadTo},
		{"to port 65536", []string{"--to", "port:65536", "--access", "link"}, askBadTo},
		{"to port not digits", []string{"--to", "port:SECRET", "--access", "link"}, askBadTo},
		{"to socket not valid", []string{"--to", "socket:SECRET", "--access", "link"}, askBadTo},
		{"to empty socket", []string{"--to", "socket:", "--access", "link"}, askBadTo},
		{"to another kind", []string{"--to", "tcp:8080", "--access", "link"}, askBadTo},
		{"max-body not digits", []string{"--to", "port:8080", "--access", "key", "--route", "GET:/x", "--max-body", "SECRET"}, askBadMaxBody},
		{"max-body too big", []string{"--to", "port:8080", "--access", "key", "--route", "GET:/x", "--max-body", "16777217"}, askBadMaxBody},
		{"max-body negative", []string{"--to", "port:8080", "--access", "key", "--route", "GET:/x", "--max-body", "-1"}, askBadMaxBody},
		{"cancel short", []string{"--cancel", "0123456"}, askBadCancel},
		{"cancel not hex", []string{"--cancel", "0123456g"}, askBadCancel},
		{"cancel upper-case", []string{"--cancel", "0123ABCD"}, askBadCancel},
		{"cancel too long", []string{"--cancel", registerID + "0"}, askBadCancel},
		{"cancel a name", []string{"--cancel", "a.example.test"}, askBadCancel},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		r := runMain(t, append([]string{"ask"}, append(c.args, "--control", path)...)...)
		if r.code != 2 || r.stdout != "" || r.stderr != "portal-blue: "+c.want+"\n" || strings.Contains(r.stderr, "SECRET") || len(got()) != 0 {
			t.Errorf("%s: exit %d, %q, %q, sent %d", c.what, r.code, r.stdout, r.stderr, len(got()))
		}
	}
	if !strings.Contains(askUnlistedPublic, "an unlisted name is not a credential") {
		t.Fatal("the unlisted refusal does not say why")
	}
}

// Proves SPEC §6 ("Proposed for phase M"): three labels are refused in a
// fixed text that does not repeat the input, and nothing is sent; a service
// whose answer to `portals` has no zone gets the fixed refusal that says to
// restart portal-blue (L-21).
func TestAskRefusedInFixedWords(t *testing.T) {
	for _, c := range []struct {
		what string
		args []string
		want string
	}{
		{"three labels", []string{"--name", "SECRETa.b.c", "--to", "port:8080", "--access", "link"}, "portal-blue: " + askTooManyLabels + "\n"},
		{"empty label", []string{"--name", "a.", "--to", "port:8080", "--access", "link"}, "portal-blue: " + askTooManyLabels + "\n"},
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

func pendingBytes(t *testing.T, qs ...control.PendingInfo) []byte {
	t.Helper()
	b, err := (&control.Pending{Requests: append([]control.PendingInfo{}, qs...)}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Proves SPEC §6 ("Proposed for phase M"): `ask --cancel <id>` takes 8 or
// more digits and matches them among the caller's own pending requests,
// those in the service's answer to `pending` and no others: one match
// sends the withdrawal by the full identifier; none and more than one are
// the same fixed refusal that does not repeat the input; a value that is
// not 8 to 32 lower-case hexadecimal digits is a usage error.
func TestAskCancel(t *testing.T) {
	one := "0123456789abcdef0123456789abcdef"
	two := "0123456799abcdef0123456789abcdef"
	other := "ffffffff89abcdef0123456789abcdef"
	own := []control.PendingInfo{
		{Name: "", ID: two, Port: 8081, Mode: control.ModeLink, Expires: 1_800_604_800},
		{Name: "a.example.test", ID: one, Port: 8080, Mode: control.ModeLink, Expires: 1_800_604_800},
		{Name: "b.example.test", Port: 8082, Mode: control.ModeLink, Expires: 1_800_604_800}, // an older daemon's: no id
	}
	cancelled, _ := (&control.Cancelled{Cancelled: true}).Marshal()
	for _, c := range []struct {
		what   string
		arg    string
		sent   string // the id withdrawn, or ""
		code   int
		stdout string
		stderr string
	}{
		{"one match of 8", "01234567" + "8", one, 0, "request 01234567 withdrawn\n", ""},
		{"one match, the full id", one, one, 0, "request 01234567 withdrawn\n", ""},
		{"one match by the second", "012345679", two, 0, "request 01234567 withdrawn\n", ""},
		{"two matches", "01234567", "", 1, "", "portal-blue: " + askCancelMiss + "\n"},
		{"none", "89abcdef", "", 1, "", "portal-blue: " + askCancelMiss + "\n"},
		// Another account's request is not in this caller's answer, so it is no match.
		{"another account's", other[:12], "", 1, "", "portal-blue: " + askCancelMiss + "\n"},
		{"short", "0123456", "", 2, "", "portal-blue: " + askBadCancel + "\n"},
		{"not hex", "0123456z", "", 2, "", "portal-blue: " + askBadCancel + "\n"},
	} {
		path, got := stubLinks(t, func(r control.Request) []byte {
			if r.Kind == control.RequestPending {
				return pendingBytes(t, own...)
			}
			return cancelled
		})
		r := runMain(t, "ask", "--cancel", c.arg, "--control", path)
		if r.code != c.code || r.stdout != c.stdout || r.stderr != c.stderr {
			t.Errorf("%s: exit %d, %q, %q", c.what, r.code, r.stdout, r.stderr)
		}
		var withdrawn []control.Request
		for _, g := range got() {
			if g.Kind == control.RequestRegisterCancel {
				withdrawn = append(withdrawn, g)
			}
		}
		if c.sent == "" && len(withdrawn) != 0 {
			t.Errorf("%s: sent %+v", c.what, withdrawn)
		}
		if c.sent != "" {
			want, err := control.ParseRequest(control.RegisterCancelByIDRequest(c.sent))
			if err != nil || len(withdrawn) != 1 || !reflect.DeepEqual(withdrawn[0], want) {
				t.Errorf("%s: sent %+v; want %+v", c.what, withdrawn, want)
			}
		}
		if strings.Contains(r.stderr, c.arg) && c.arg != "" {
			t.Errorf("%s: the refusal repeats the input: %q", c.what, r.stderr)
		}
	}
	// An older daemon does not understand `pending`.
	older, _ := (&control.Refusal{Refused: control.ReasonNotUnderstood}).Marshal()
	path, _ := stubLinks(t, func(control.Request) []byte { return older })
	if r := runMain(t, "ask", "--cancel", "01234567", "--control", path); r.code != 1 || r.stderr != "portal-blue: "+askOldService+"\n" {
		t.Errorf("older daemon: exit %d, %q", r.code, r.stderr)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the old name form of --cancel is
// gone: a label is not an identifier, and the usage text does not show it.
func TestAskCancelByNameIsGone(t *testing.T) {
	if strings.Contains(usageLine, "--cancel <label>") || !strings.Contains(usageLine, "portal-blue ask --cancel <id>") {
		t.Fatal("the usage text does not show --cancel <id> alone")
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

// Proves SPEC §6 ("Proposed for phase M"): the old forms of `ask`, the old
// words `--port` and `--mode`, `open` as an access, a missing flag, a cancel
// mixed with another option, and extra arguments are usage errors, and
// nothing is sent (L-20, C-5).
func TestAskUsage(t *testing.T) {
	for _, args := range [][]string{
		{"ask"},
		{"ask", "a"},
		{"ask", "--name", "a"},
		{"ask", "--name", "a", "--to", "port:8080"},
		{"ask", "--name", "a", "--access", "link"},
		{"ask", "--to", "port:8080"},
		{"ask", "--access", "link"},
		{"ask", "--name", "", "--to", "port:8080", "--access", "link"},
		{"ask", "--name", "a", "--port", "8080", "--access", "link"},
		{"ask", "--name", "a", "--to", "port:8080", "--mode", "link"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "open"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link,key"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "Link"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link", "a"},
		{"ask", "--cancel"},
		{"ask", "--cancel", "01234567", "--to", "port:8080"},
		{"ask", "--cancel", "01234567", "--access", "link"},
		{"ask", "--cancel", "01234567", "--name", "a"},
		{"ask", "--cancel", "01234567", "--route", "GET:/x"},
		{"ask", "--cancel", "01234567", "--max-body", "5"},
		{"ask", "--cancel", "01234567", "a"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link", "--ttl", "1h"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link", "--socket", "x"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		r := runMain(t, append(args, "--control", path)...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || r.stderr != "usage: "+formsAsk+"\n" || len(got()) != 0 {
			t.Errorf("%q: exit %d, stderr %q, sent %d", args, r.code, r.stderr, len(got()))
		}
	}
	for _, u := range []string{"portal-blue ask --to port:<n>|socket:<name> --access public|link|key|link+key [--name <label>[.<wildcard-label>]] [--route <METHOD>[,<METHOD>...]:<path>] [--max-body <bytes>]", "portal-blue ask --cancel <id>"} {
		if !strings.Contains(usageLine, u) {
			t.Errorf("the usage text lacks %q", u)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): each refusal of `ask` and
// `ask --cancel`, the six new ones included, is a fixed sentence, exit 1,
// nothing on standard output; the sentences for a socket that is not the
// caller's and a socket not named after the account state the rule; an
// older daemon that does not understand the request is told to restart.
func TestAskRefusals(t *testing.T) {
	for _, c := range []struct {
		reason string
		cancel bool
		want   string
	}{
		{control.ReasonPortNotYours, false, "portal-blue: " + registerPortNotMe + "\n"},
		{control.ReasonNotAllowed, false, "portal-blue: this account may not ask for a portal: root, nobody, the service's own account and an account without exactly one entry in the account file cannot\n"},
		{control.ReasonPortNotAllowed, false, "portal-blue: the port must be from 1024 to 65535: a privileged port cannot be asked for\n"},
		{control.ReasonNameNotAllowed, false, "portal-blue: that portal cannot be asked for: it must be one label directly under this machine's zone, or for the wildcard's account one label under the wildcard, not reserved, not shaped like an unlisted portal's name, and not a portal the machine already has\n"},
		// Proves SPEC §6 ("Proposed for phase M"): "already asked for" is told as a name, or this account's destination, already pending.
		{control.ReasonNameAskedFor, false, "portal-blue: " + registerAskedFor + "\n"},
		{control.ReasonTooManyRequests, false, "portal-blue: too many requests are pending: at most four for an account and sixteen in all\n"},
		{control.ReasonNotSaved, false, "portal-blue: the service could not save the request, so none was made\n"},
		{control.ReasonNoSuchRequest, true, "portal-blue: this account has no pending request with that identifier\n"},
		{control.ReasonNotSaved, true, "portal-blue: the service could not save the withdrawal, so the request is still pending\n"},
		{control.ReasonNotAdmitted, false, "portal-blue: the service refused: caller not admitted\n"},
		{control.ReasonUnlistedPublic, false, "portal-blue: an unlisted portal cannot have public access: an unlisted name is not a credential\n"},
		{control.ReasonRouteNotAllowed, false, "portal-blue: the route is not allowed: " + askRouteBad + ", and it goes only with an access that has key\n"},
		{control.ReasonNoWildcard, false, "portal-blue: this machine has no wildcard for unlisted portals: ask the admin\n"},
		{control.ReasonSocketNotAllowed, false, "portal-blue: that socket name is not valid: lower-case letters, digits and hyphens, at most 63 bytes, not starting or ending with a hyphen\n"},
		{control.ReasonSocketNotYours, false, "portal-blue: " + registerSocketNotMe + "\n"},
		{control.ReasonSocketNotNamed, false, "portal-blue: " + registerSocketNamed + "\n"},
		{control.ReasonNotUnderstood, false, "portal-blue: " + askOldService + "\n"},
	} {
		b := refusalBytes(t, c.reason)
		path, _ := stubLinks(t, func(r control.Request) []byte {
			if r.Kind == control.RequestPending {
				return pendingBytes(t, control.PendingInfo{Name: "a.example.test", ID: registerID, Port: 8080, Mode: control.ModeLink, Expires: 1_800_604_800})
			}
			return b
		})
		args := []string{"ask", "--name", "a", "--to", "port:8080", "--access", "public", "--control", path}
		if c.cancel {
			args = []string{"ask", "--cancel", "01234567", "--control", path}
		}
		r := runMain(t, args...)
		if r.code != 1 || r.stdout != "" || r.stderr != c.want {
			t.Errorf("%s: exit %d, %q, %q", c.reason, r.code, r.stdout, r.stderr)
		}
	}
	for _, rule := range []struct{ text, want string }{
		{registerPortNotMe, "only the account whose service takes connections on that port can ask for a portal for it"},
		{registerSocketNotMe, "only the account whose service is listening on that socket in the sockets directory, with the file its own and open to portal-blue's group, can ask for a portal for it"},
		// Proves SPEC §6 ("Proposed for phase M"): the naming refusal states the whole rule, the longer account's name with it.
		{registerSocketNamed, "named after the account that asks, <account> or <account>-<more>, and not after a longer account's name"},
		{registerAskedFor, "the same destination by this account"},
		{registerAskedFor, "portal-blue ask --cancel <id>"},
		{askUnlistedPublic, "an unlisted portal cannot have public access: an unlisted name is not a credential"},
		{askOldService, "restart portal-blue"},
	} {
		if !strings.Contains(rule.text, rule.want) {
			t.Fatalf("%q does not say %q", rule.text, rule.want)
		}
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
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal asked for with public access is "unlisted public".
		{blue.ErrRequestUnlistedPublic, control.ReasonUnlistedPublic},
		// Proves SPEC §6 ("Proposed for phase M"): a route missing, unwanted or not valid is "route not allowed".
		{blue.ErrRequestRoute, control.ReasonRouteNotAllowed},
		// Proves SPEC §6 ("Proposed for phase M"): an unlisted portal on a machine with no wildcard is "no wildcard".
		{blue.ErrRequestNoWildcard, control.ReasonNoWildcard},
		// Proves SPEC §6 ("Proposed for phase M"): a socket name that is not valid is "socket not allowed".
		{blue.ErrRequestSocket, control.ReasonSocketNotAllowed},
		// Proves SPEC §6 ("Proposed for phase M"): a socket not named after the asker's account is "socket not named after your account".
		{blue.ErrSocketNotNamed, control.ReasonSocketNotNamed},
		// Proves SPEC §6 ("Proposed for phase M"): a socket the asker's process does not serve is "socket not yours".
		{blue.ErrSocketNotYours, control.ReasonSocketNotYours},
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
