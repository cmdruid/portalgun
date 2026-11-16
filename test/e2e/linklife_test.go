package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const (
	lifeName      = "life.example.test"
	lifeCookie    = "__Host-portalgun.session"
	lifeMayNot    = "portal-blue: this account may not manage links for that portal\n"
	lifeNoSuch    = "portal-blue: the portal has no link with that identifier\n"
	lifeBadOption = "portal-blue: the service refused the options: --ttl and --session at most 7d, --uses at most 10, --idle at most --session, --payload at most 1024 bytes of printable ASCII not beginning or ending with a space\n"
)

// lifeWorld is a running system with one link name, owned by svc, and the
// commands of the private machine run as an account.
type lifeWorld struct {
	t       *testing.T
	w       *world
	svc     *recordingService
	socket  string
	browser *http.Client
	blue    func(as int64, args ...string) (int, string, string)
}

// startLifeWorld builds the whole system on loopback as an operator would,
// as TestLinkEndToEnd does: red, blue, a link name owned by svc, served.
func startLifeWorld(t *testing.T) *lifeWorld {
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState, socket := filepath.Join(tmp, "blue"), filepath.Join(tmp, "run", "control.sock")
	if err := os.Mkdir(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	far := &receiver{spool: spool}
	dns := &records{}
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: dns, Transport: far}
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

	var playing atomic.Int64
	playing.Store(-1)
	accounts := "root:x:0:0:root:/root:/bin/sh\nsvc:x:" + strconv.Itoa(svcUID) + ":" + strconv.Itoa(svcUID) + "::/home/svc:/bin/sh\n" +
		"bystander:x:" + strconv.Itoa(bystanderUID) + ":" + strconv.Itoa(bystanderUID) + "::/home/b:/bin/sh\n"
	kernel := &svcKernel{}
	opts := bluecmd.Options{
		Caller: func(c *net.UnixConn) (control.Caller, bool) {
			if v := playing.Load(); v >= 0 {
				return control.Caller{UID: uint32(v)}, true
			}
			return control.PeerCaller(c)
		},
		AccountFile:  func() ([]byte, error) { return []byte(accounts), nil },
		PeerOf:       kernel.peerOf,
		DialPort:     kernel.dial,
		ConfirmAfter: quickConfirm,
	}
	portalBlue := func(as int64, args ...string) (int, string, string) {
		t.Helper()
		playing.Store(as)
		defer playing.Store(-1)
		var out, errs bytes.Buffer
		code := bluecmd.MainOptions(ctx, opts, args, strings.NewReader(""), &out, &errs)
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
		redcmd.Run(ctx, []string{"run", "--state", redState, "--spool", spool, "--listen", listen, "--listen-http", ""},
			func(string) string { return "" }, strings.NewReader(""), io.Discard, &redLog)
	}()
	must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	invite := strings.TrimSpace(must(0, "gateway", "show", "red1"))
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	code, pair, errs := portalBlue(-1, "setup", invite, "--agree-tos", "--state", blueState,
		"--authority", authority.DirectoryURL,
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem"))
	if code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, errs)
	}
	must(0, "machine", "add", "private", "--gateway", "red1", "--pair", strings.TrimSpace(pair))
	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, opts, []string{"run", "--state", blueState, "--control", socket, "--dial", listen},
			strings.NewReader(""), io.Discard, &blueLog)
	}()

	out = must(0, "open", "--name", "life", "--on", "private", "--to", "port:"+port, "--access", "link", "--account", "svc:"+strconv.Itoa(svcUID))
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
	return &lifeWorld{t: t, w: w, svc: svc, socket: socket, browser: browser, blue: portalBlue}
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

// newLink runs `link new` as svc with args and returns the link's token
// and identifier.
func (l *lifeWorld) newLink(args ...string) (token, id string) {
	l.t.Helper()
	code, out, errs := l.blue(svcUID, append([]string{"link", "new", lifeName, "--control", l.socket}, args...)...)
	m := regexp.MustCompile(`^https://` + regexp.QuoteMeta(lifeName) + `/\.portalgun/link\?t=([A-Za-z0-9_-]{43})\n$`).FindStringSubmatch(out)
	idm := regexp.MustCompile(`^link ([0-9a-f]{32}), expires \S+\n$`).FindStringSubmatch(errs)
	if code != 0 || m == nil || idm == nil {
		l.t.Fatalf("link new %q: exit %d, stdout %q, stderr %q", args, code, out, errs)
	}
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

// list runs `link list` as svc and returns its lines.
func (l *lifeWorld) list() []string {
	l.t.Helper()
	code, out, errs := l.blue(svcUID, "link", "list", lifeName, "--control", l.socket)
	if code != 0 || errs != "" {
		l.t.Fatalf("link list: exit %d, stderr %q", code, errs)
	}
	if out == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(out, "\n"), "\n")
}

// Proves SPEC §6 and §9: the life of links by the commands, end to end. A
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

	// Proves SPEC §6 and §9: `link list` shows a link with its uses left and its lifetimes as given.
	cookieA, _, _ := l.confirm(clientA, token1)
	if cookieA == "" {
		t.Fatal("the first confirmation was refused")
	}
	lines := l.list()
	if len(lines) != 2 {
		t.Fatalf("link list after one use: %q", lines)
	}
	f := strings.Split(lines[0], "\t")
	if len(f) != 6 || f[0] != "link" || f[1] != link1 || f[3] != "uses-left 1" || f[4] != "session 1h" || f[5] != "idle 1h" ||
		!regexp.MustCompile(`^expires \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`).MatchString(f[2]) {
		t.Fatalf("the link's line is %q", lines[0])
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

	// b. The listing shows both sessions with the identifiers the service saw.
	// Proves SPEC §9: `link list` shows each session with its link's identifier and the session's own, as the service saw them.
	sessions := map[string]bool{}
	for _, line := range l.list() {
		f := strings.Split(line, "\t")
		switch f[0] {
		case "link":
			if f[1] != link1 {
				t.Fatalf("an unknown link: %q", line)
			}
		case "session":
			if len(f) != 6 || f[2] != "link "+link1 || !strings.HasPrefix(f[3], "made ") || !strings.HasPrefix(f[4], "expires ") || !strings.HasPrefix(f[5], "last ") {
				t.Fatalf("the session's line is %q", line)
			}
			sessions[f[1]] = true
		default:
			t.Fatalf("an unknown line: %q", line)
		}
	}
	if len(sessions) != 2 || !sessions[seen["A"]] || !sessions[seen["B"]] {
		t.Fatalf("the listed sessions %v; the service saw %v", sessions, seen)
	}
	// Proves SPEC §6: a bystander's `link list` prints only that it may not.
	if code, out, errs := l.blue(bystanderUID, "link", "list", lifeName, "--control", l.socket); code != 1 || out != "" || errs != lifeMayNot {
		t.Fatalf("link list as a bystander: exit %d, %q, %q", code, out, errs)
	}

	// c. Revoking one link while a WebSocket is open on it, beside another link.
	token2, link2 := l.newLink()
	cookieC, _, _ := l.confirm(l.client(), token2)
	if cookieC == "" {
		t.Fatal("the other link's confirmation was refused")
	}
	// Proves SPEC §6: an account that does not own the name is told only that it may not, whether the link exists or not, and nothing is ended.
	nothing := strings.Repeat("0", 32)
	for _, id := range []string{link1, nothing} {
		if code, out, errs := l.blue(bystanderUID, "link", "revoke", lifeName, id, "--control", l.socket); code != 1 || out != "" || errs != lifeMayNot {
			t.Fatalf("link revoke %s as a bystander: exit %d, %q, %q", id[:4], code, out, errs)
		}
	}
	if code, out, errs := l.blue(bystanderUID, "link", "revoke", lifeName, "--all", "--control", l.socket); code != 1 || out != "" || errs != lifeMayNot {
		t.Fatalf("link revoke --all as a bystander: exit %d, %q, %q", code, out, errs)
	}
	if resp, _ := l.send(l.client(), "GET", "/page", "", cookieA); resp.StatusCode != http.StatusOK {
		t.Fatalf("a bystander's revocation ended a session: %d", resp.StatusCode)
	}
	// Proves SPEC §6: an identifier the name lacks is "no such link" to its owner.
	if code, out, errs := l.blue(svcUID, "link", "revoke", lifeName, nothing, "--control", l.socket); code != 1 || out != "" || errs != lifeNoSuch {
		t.Fatalf("link revoke of an unknown link: exit %d, %q, %q", code, out, errs)
	}

	// Proves SPEC §6 and §9: revoking a link ends its sessions and the WebSocket one had open, says how many ended, and leaves another link's session.
	if code, out, errs := l.blue(svcUID, "link", "revoke", lifeName, link1, "--control", l.socket); code != 0 || out != "revoked; 2 sessions ended\n" || errs != "" {
		t.Fatalf("link revoke: exit %d, %q, %q", code, out, errs)
	}
	readEnds(t, wsA, 10*time.Second, "the WebSocket of a revoked link's session")
	for name, cookie := range map[string]string{"A": cookieA, "B": cookieB} {
		if resp, _ := l.send(l.client(), "GET", "/page", "", cookie); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("session %s after the revocation: %d", name, resp.StatusCode)
		}
	}
	for _, line := range l.list() {
		if strings.Contains(line, link1) || strings.Contains(line, seen["A"]) || strings.Contains(line, seen["B"]) {
			t.Fatalf("link list still shows the revoked link: %q", line)
		}
	}
	if resp, body := l.send(l.client(), "GET", "/page", "", cookieC); resp.StatusCode != http.StatusOK || body != "service at "+lifeName {
		t.Fatalf("the other link's session: %d %q", resp.StatusCode, body)
	}
	if v := l.svc.last(t).header.Values("X-Portalgun-Link"); len(v) != 1 || v[0] != link2 {
		t.Fatalf("the other link's X-Portalgun-Link %q", v)
	}

	// d. --all ends the other link's session too.
	// Proves SPEC §6 and §9: `link revoke --all` ends every session of the name and says how many.
	if code, out, errs := l.blue(svcUID, "link", "revoke", lifeName, "--all", "--control", l.socket); code != 0 || out != "revoked; 1 sessions ended\n" || errs != "" {
		t.Fatalf("link revoke --all: exit %d, %q, %q", code, out, errs)
	}
	if resp, _ := l.send(l.client(), "GET", "/page", "", cookieC); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the other link's session after --all: %d", resp.StatusCode)
	}
	if lines := l.list(); len(lines) != 0 {
		t.Fatalf("link list after --all: %q", lines)
	}

	// e. Signing out.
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

	// f. Options the service refuses make nothing.
	before := l.list()
	for _, args := range [][]string{
		// Proves SPEC §6: a lifetime over seven days is refused.
		{"--ttl", "8d"},
		// Proves SPEC §6: more than ten uses is refused.
		{"--uses", "11"},
		// Proves SPEC §6: an idle timeout over the session's lifetime is refused.
		{"--idle", "2h", "--session", "1h"},
		// Proves SPEC §6: a payload that ends in a space is refused.
		{"--payload", "ends in a space "},
	} {
		code, out, errs := l.blue(svcUID, append([]string{"link", "new", lifeName, "--control", l.socket}, args...)...)
		if code != 1 || out != "" || errs != lifeBadOption {
			t.Errorf("link new %q: exit %d, %q, %q", args, code, out, errs)
		}
	}
	if after := l.list(); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Fatalf("a refused link new changed the listing: %q then %q", before, after)
	}
}
