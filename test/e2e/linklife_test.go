package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const (
	lifeName      = "life.example.test"
	lifeCookie    = "__Host-portalgun.session"
	lifeNoSuch    = "portalgun: refused: no link of this portal has that identifier\n"
	lifeBadOption = "portalgun: the link's options are not allowed: ttl and session up to 7 days, uses 1 to 10, idle up to the session\n"
	lifeBadText   = "portalgun: the payload is at most 128 bytes of printable ASCII, not beginning or ending with a space\n"
)

// lifeWorld is a running system with one link name, owned by svc, and the
// admin's commands, with standard output and standard error apart.
type lifeWorld struct {
	t       *testing.T
	w       *world
	svc     *recordingService
	browser *http.Client
	admin   func(args ...string) (int, string, string)
}

// startLifeWorld builds the whole system on loopback as an operator would,
// as TestLinkEndToEnd does: red, blue, a link name owned by svc, served.
func startLifeWorld(t *testing.T) *lifeWorld {
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState := filepath.Join(tmp, "blue")
	far := &receiver{spool: spool}
	dns := &records{}
	hooks := newRelayHooks(t)
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: dns, Transport: far, KnownAuthority: knownTestAuthority}
	must := func(want int, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &out, &out
		if code := admin.Run(ctx, e, args); code != want {
			t.Fatalf("portalgun %s: exit %d, want %d:\n%s", strings.Join(args, " "), code, want, out.String())
		}
		return out.String()
	}

	opts := bluecmd.Options{ConfirmAfter: quickConfirm}
	portalBlue := func(args ...string) (int, string, string) {
		t.Helper()
		var out, errs bytes.Buffer
		code := 0
		// Setup and wildcard-issuer reach the authority from the machine's
		// own address, not through the relay (phase P, D-13).
		hooks.setUp(func() { code = bluecmd.MainOptions(ctx, opts, args, strings.NewReader(""), &out, &errs) })
		return code, out.String(), errs.String()
	}

	svc := &recordingService{}
	service := httptest.NewServer(svc)
	t.Cleanup(service.Close)
	port := strconv.Itoa(service.Listener.Addr().(*net.TCPAddr).Port)
	listen := "127.0.0.1:" + strconv.Itoa(tlsPort)

	out := must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
	adminKey := field(t, out, "--admin-key")
	var redOut, redErr bytes.Buffer
	if code := redcmd.Run(ctx, []string{"init", "--zone", "example.test", "--admin-key", adminKey, "--state", redState},
		func(string) string { return "" }, strings.NewReader(""), &redOut, &redErr); code != 0 {
		t.Fatalf("portal-red init: exit %d: %s", code, redErr.String())
	}
	tunnelKey := strings.TrimSpace(redOut.String())
	var redLog, blueLog syncBuffer
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("portal-red log:\n%s\nportal-blue log:\n%s", redLog.String(), blueLog.String())
		}
	})
	running.Add(1)
	go func() {
		defer running.Done()
		redcmd.RunOptions(ctx, hooks.redOptions(), []string{"run", "--state", redState, "--spool", spool, "--listen", listen, "--listen-http", hooks.httpAddr},
			func(string) string { return "" }, strings.NewReader(""), io.Discard, &redLog)
	}()
	must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	invite := strings.TrimSpace(must(0, "gateway", "show", "red1"))
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	// The services here are on ports: one account runs everything, so a socket
	// of the test's would be blue's own, which blue refuses (phase P, D-1).
	code, pair, errs := portalBlue("setup", invite, "--agree-tos", "--allow-ports", "--state", blueState,
		"--authority", frontURL(),
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem"))
	if code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, errs)
	}
	// The pairing string and the account line come on standard input (phase P, D-2a).
	{
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(strings.TrimSpace(pair)+"\n"), &out, &out
		if code := admin.Run(ctx, e, []string{"machine", "add", "private", "--gateway", "red1"}); code != 0 {
			t.Fatalf("portalgun machine add: exit %d:\n%s", code, out.String())
		}
	}
	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, hooks.blueOptions(opts), []string{"run", "--state", blueState, "--dial", listen},
			strings.NewReader(""), io.Discard, &blueLog)
	}()

	out = must(0, "open", "--name", "life", "private", port, "--restricted")
	prefix, value := lifeName+". CAA 0 issue ", ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			value = strings.Trim(strings.TrimPrefix(line, prefix), `"`)
		}
	}
	if value == "" {
		t.Fatalf("open printed no CAA record:\n%s", out)
	}
	dns.publish(lifeName, value)
	must(0, "verify", lifeName)

	w := &world{t: t}
	browser := w.browser()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(browser.CloseIdleConnections)
	testutil.Eventually(t, 90*time.Second, lifeName+" to be served", func() bool {
		resp, err := browser.Get("https://" + lifeName + "/")
		if err != nil {
			browser.CloseIdleConnections()
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusUnauthorized
	})
	return &lifeWorld{t: t, w: w, svc: svc, browser: browser,
		admin: func(args ...string) (int, string, string) { return adminSplit(ctx, env, args...) }}
}

// send makes a request to the link name as a browser would, with a cookie
// if given, on a connection of its own client.
func (l *lifeWorld) send(client *http.Client, method, path, body, cookie string) (*http.Response, string) {
	l.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, "https://"+lifeName+path, rd)
	if err != nil {
		l.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != "" {
		req.Header.Set("Cookie", lifeCookie+"="+cookie)
	}
	if method == "POST" {
		// What a browser sends with a form posted from the name's own page.
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Origin", "null")
	}
	resp, err := client.Do(req)
	if err != nil {
		l.t.Fatalf("%s %s: %v", method, path, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// newLink runs `link generate` on the admin host with args, waits until blue
// shows the link's page, and returns the link's token and identifier.
func (l *lifeWorld) newLink(args ...string) (token, id string) {
	l.t.Helper()
	code, out, errs := l.admin(append([]string{"link", "generate", lifeName}, args...)...)
	m := regexp.MustCompile(`^https://` + regexp.QuoteMeta(lifeName) + `/\.portalgun/link\?t=([A-Za-z0-9_-]{43})\n$`).FindStringSubmatch(out)
	idm := regexp.MustCompile(`(?m)^link ([0-9a-f]{32}) of \S+ expires \S+, uses \d+, sessions of \S+, idle \S+$`).FindStringSubmatch(errs)
	if code != 0 || m == nil || idm == nil {
		l.t.Fatalf("link generate %q: exit %d, stdout %q, stderr %q", args, code, out, errs)
	}
	// The gateway holds the grant; blue receives it a little later. Opening
	// a link's page uses nothing.
	testutil.Eventually(l.t, 60*time.Second, "blue to show the new link's page", func() bool {
		resp, err := l.browser.Get("https://" + lifeName + "/.portalgun/link?t=" + m[1])
		if err != nil {
			l.browser.CloseIdleConnections()
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	return m[1], idm[1]
}

// quickConfirm is blue's ConfirmAfter in every world here that makes links:
// a confirmation counts as soon as its link's page has been served, so that
// no test waits a real second before it confirms. The page is still opened
// first: a confirmation whose page blue has not served is not counted (SPEC
// §6). The one-second default is proved in internal/blue and by the browser
// gate's double-click test.
const quickConfirm = time.Nanosecond

// confirm opens a link and confirms it once its page has been served, on a
// client of its own, and returns the cookie's value, or "" with the
// response when it was refused.
func (l *lifeWorld) confirm(client *http.Client, token string) (string, *http.Response, string) {
	l.t.Helper()
	l.send(client, "GET", "/.portalgun/link?t="+token, "", "")
	resp, body := l.send(client, "POST", "/.portalgun/link", "t="+token, "")
	if resp.StatusCode != http.StatusSeeOther {
		return "", resp, body
	}
	for _, c := range resp.Cookies() {
		if c.Name == lifeCookie {
			return c.Value, resp, body
		}
	}
	l.t.Fatal("a confirmation without the session cookie")
	return "", nil, ""
}

// client is a browser of its own: its own connections, no cookie jar.
func (l *lifeWorld) client() *http.Client {
	c := l.w.browser()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	l.t.Cleanup(c.CloseIdleConnections)
	return c
}

// openWSAs opens a WebSocket on /ws with the session cookie, on a
// connection of its own, and checks one echo.
func (l *lifeWorld) openWSAs(cookie string) *websocket.Conn {
	l.t.Helper()
	conn, err := l.w.dialTLS(lifeName)
	if err != nil {
		l.t.Fatal(err)
	}
	cfg, err := websocket.NewConfig("wss://"+lifeName+"/ws", "https://"+lifeName)
	if err != nil {
		l.t.Fatal(err)
	}
	cfg.Header = http.Header{"Cookie": {lifeCookie + "=" + cookie}}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { ws.Close() })
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var got string
	if err := websocket.Message.Send(ws, "hi"); err != nil {
		l.t.Fatal(err)
	}
	if err := websocket.Message.Receive(ws, &got); err != nil || got != "hi" {
		l.t.Fatalf("echo: %q, %v", got, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return ws
}

// list runs `link list` on the admin host and returns its lines for links,
// without the last line about the machine's report.
func (l *lifeWorld) list() []string {
	l.t.Helper()
	code, out, errs := l.admin("link", "list", lifeName)
	if code != 0 || errs != "" {
		l.t.Fatalf("link list: exit %d, stderr %q", code, errs)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if regexp.MustCompile(`^[0-9a-f]{32} made `).MatchString(line) {
			lines = append(lines, line)
		}
	}
	return lines
}

// Proves SPEC §6 ("Proposed for phase N"): the life of links by the commands, end to end. A
// link made with options carries its payload to the service byte for byte,
// on a request and on a WebSocket's opening request; its two uses make two
// sessions of one link and a third confirmation is refused; `link list`
// shows them; `link revoke` ends a link's sessions and their WebSocket and
// leaves another link's; `--all` ends the rest; signing out ends one
// session and its WebSocket; and the options the service refuses print
// fixed sentences and make nothing.
func TestLinkLifeEndToEnd(t *testing.T) {
	hex32 := regexp.MustCompile(`^[0-9a-f]{32}$`)
	l := startLifeWorld(t)
	const payload = `{"user":"ada","n":1}`

	// a. A link with options.
	token1, link1 := l.newLink("--ttl", "2h", "--uses", "2", "--session", "1h", "--payload", payload)
	clientA, clientB := l.client(), l.client()

	// Proves SPEC §6 ("Proposed for phase N"): `link list` shows a link by its identifier with its uses and its payload as given.
	cookieA, _, _ := l.confirm(clientA, token1)
	if cookieA == "" {
		t.Fatal("the first confirmation was refused")
	}
	lines := l.list()
	if len(lines) != 1 || !regexp.MustCompile(`^`+link1+` made \S+ expires \S+ uses 2 left \S+ sessions \S+ listed until \S+ payload `+regexp.QuoteMeta(strconv.Quote(payload))+`$`).MatchString(lines[0]) {
		t.Fatalf("link list after one use: %q", lines)
	}

	cookieB, _, _ := l.confirm(clientB, token1)
	if cookieB == "" || cookieB == cookieA {
		t.Fatal("the second confirmation was refused or gave the same cookie")
	}
	// Proves SPEC §6: a link of two uses cannot be confirmed a third time.
	if got, resp, body := l.confirm(l.client(), token1); got != "" || resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "This link cannot be used") {
		t.Fatalf("a third confirmation: %q, %d, %q", got, resp.StatusCode, body)
	}

	// Proves SPEC §6: the payload reaches the service byte for byte on a request, with the link's identifier, and each session has its own.
	seen := map[string]string{}
	for name, cookie := range map[string]string{"A": cookieA, "B": cookieB} {
		resp, body := l.send(l.client(), "GET", "/page", "", cookie)
		if resp.StatusCode != http.StatusOK || body != "service at "+lifeName {
			t.Fatalf("session %s: %d %q", name, resp.StatusCode, body)
		}
		h := l.svc.last(t).header
		if v := h.Values("X-Portalgun-Payload"); len(v) != 1 || v[0] != payload {
			t.Fatalf("session %s: X-Portalgun-Payload %q", name, v)
		}
		if v := h.Values("X-Portalgun-Link"); len(v) != 1 || v[0] != link1 {
			t.Fatalf("session %s: X-Portalgun-Link %q", name, v)
		}
		if v := h.Values("X-Portalgun-Session"); len(v) != 1 || !hex32.MatchString(v[0]) {
			t.Fatalf("session %s: X-Portalgun-Session %q", name, v)
		} else {
			seen[name] = v[0]
		}
	}
	if seen["A"] == seen["B"] {
		t.Fatal("two clients got the same session")
	}

	// Proves SPEC §6: the payload reaches the service byte for byte on a WebSocket's opening request too.
	wsA := l.openWSAs(cookieA)
	if v := l.svc.last(t).header.Values("X-Portalgun-Payload"); len(v) != 1 || v[0] != payload {
		t.Fatalf("the WebSocket's X-Portalgun-Payload %q", v)
	}
	if v := l.svc.last(t).header.Values("X-Portalgun-Session"); len(v) != 1 || v[0] != seen["A"] {
		t.Fatalf("the WebSocket's X-Portalgun-Session %q; want %q", v, seen["A"])
	}

	// b. Revoking one link while a WebSocket is open on it, beside another link.
	token2, link2 := l.newLink()
	cookieC, _, _ := l.confirm(l.client(), token2)
	if cookieC == "" {
		t.Fatal("the other link's confirmation was refused")
	}
	// Proves SPEC §6 ("Proposed for phase N"): an identifier the portal lacks is refused as "no link of this portal has that identifier", and nothing is ended.
	nothing := strings.Repeat("0", 32)
	if code, out, errs := l.admin("link", "revoke", lifeName, nothing); code != 1 || out != "" || errs != lifeNoSuch {
		t.Fatalf("link revoke of an unknown link: exit %d, %q, %q", code, out, errs)
	}
	if resp, _ := l.send(l.client(), "GET", "/page", "", cookieA); resp.StatusCode != http.StatusOK {
		t.Fatalf("a refused revocation ended a session: %d", resp.StatusCode)
	}

	// Proves SPEC §6 ("Proposed for phase N"): revoking a link ends its sessions and the WebSocket one had open once blue receives the grant, and leaves another link's session.
	if code, out, errs := l.admin("link", "revoke", lifeName, link1); code != 0 || !strings.Contains(out+errs, "link "+link1+" of "+lifeName+" ends with its sessions when the machine receives the grant") {
		t.Fatalf("link revoke: exit %d, %q, %q", code, out, errs)
	}
	readEnds(t, wsA, 60*time.Second, "the WebSocket of a revoked link's session")
	for name, cookie := range map[string]string{"A": cookieA, "B": cookieB} {
		testutil.Eventually(t, 60*time.Second, "session "+name+" to end after the revocation", func() bool {
			resp, _ := l.send(l.client(), "GET", "/page", "", cookie)
			return resp.StatusCode == http.StatusUnauthorized
		})
	}
	for _, line := range l.list() {
		if strings.Contains(line, link1) {
			t.Fatalf("link list still shows the revoked link: %q", line)
		}
	}
	if resp, body := l.send(l.client(), "GET", "/page", "", cookieC); resp.StatusCode != http.StatusOK || body != "service at "+lifeName {
		t.Fatalf("the other link's session: %d %q", resp.StatusCode, body)
	}
	if v := l.svc.last(t).header.Values("X-Portalgun-Link"); len(v) != 1 || v[0] != link2 {
		t.Fatalf("the other link's X-Portalgun-Link %q", v)
	}

	// c. --all ends the other link's session too.
	// Proves SPEC §6 ("Proposed for phase N"): `link revoke --all` ends every link and session of the portal once blue receives the grant.
	if code, out, errs := l.admin("link", "revoke", lifeName, "--all"); code != 0 || !strings.Contains(out+errs, "every link and session of "+lifeName+" ends when the machine receives the grant") {
		t.Fatalf("link revoke --all: exit %d, %q, %q", code, out, errs)
	}
	testutil.Eventually(t, 60*time.Second, "the other link's session to end after --all", func() bool {
		resp, _ := l.send(l.client(), "GET", "/page", "", cookieC)
		return resp.StatusCode == http.StatusUnauthorized
	})
	if lines := l.list(); len(lines) != 0 {
		t.Fatalf("link list after --all: %q", lines)
	}

	// d. Signing out.
	token3, _ := l.newLink()
	cookieD, _, _ := l.confirm(l.client(), token3)
	if cookieD == "" {
		t.Fatal("the signing-out link's confirmation was refused")
	}
	wsD := l.openWSAs(cookieD)
	// Proves SPEC §6: signing out answers 200 and expires the cookie; the cookie is no session after, and a WebSocket the session had open on another connection ends.
	resp, _ := l.send(l.client(), "POST", "/.portalgun/logout", "", cookieD)
	var expired bool
	for _, c := range resp.Cookies() {
		if c.Name == lifeCookie && (c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(time.Now()))) {
			expired = true
		}
	}
	if resp.StatusCode != http.StatusOK || !expired {
		t.Fatalf("signing out: %d, Set-Cookie %q", resp.StatusCode, resp.Header.Values("Set-Cookie"))
	}
	if resp, _ := l.send(l.client(), "GET", "/page", "", cookieD); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the cookie after signing out: %d", resp.StatusCode)
	}
	readEnds(t, wsD, 10*time.Second, "the WebSocket of a session that signed out")

	// e. Options the admin refuses make nothing.
	before := l.list()
	for _, c := range []struct {
		args []string
		text string
	}{
		// Proves SPEC §6 ("Proposed for phase N"): a lifetime over seven days is refused.
		{[]string{"--ttl", "8d"}, lifeBadOption},
		// Proves SPEC §6 ("Proposed for phase N"): more than ten uses is refused.
		{[]string{"--uses", "11"}, lifeBadOption},
		// Proves SPEC §6 ("Proposed for phase N"): an idle timeout over the session's lifetime is refused.
		{[]string{"--idle", "2h", "--session", "1h"}, lifeBadOption},
		// Proves SPEC §6 ("Proposed for phase N"): a payload that ends in a space is refused.
		{[]string{"--payload", "ends in a space "}, lifeBadText},
	} {
		code, out, errs := l.admin(append([]string{"link", "generate", lifeName}, c.args...)...)
		if code != 2 || out != "" || errs != c.text {
			t.Errorf("link generate %q: exit %d, %q, %q", c.args, code, out, errs)
		}
	}
	if after := l.list(); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Fatalf("a refused link generate changed the listing: %q then %q", before, after)
	}
}
