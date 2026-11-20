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
	linkName     = "link.example.test"
	linkOpenName = "plain.example.test"
)

// heard is what the test service received of one request.
type heard struct {
	host, uri string
	header    http.Header
}

// recordingService records every request and echoes WebSocket messages at
// /ws.
type recordingService struct {
	mu    sync.Mutex
	heard []heard
}

func (s *recordingService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.heard = append(s.heard, heard{host: r.Host, uri: r.RequestURI, header: r.Header.Clone()})
	s.mu.Unlock()
	if r.URL.Path == "/ws" {
		websocket.Handler(func(ws *websocket.Conn) { _, _ = io.Copy(ws, ws) }).ServeHTTP(w, r)
		return
	}
	_, _ = io.WriteString(w, "service at "+r.Host)
}

func (s *recordingService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.heard)
}

func (s *recordingService) last(t *testing.T) heard {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.heard) == 0 {
		t.Fatal("the service heard nothing")
	}
	return s.heard[len(s.heard)-1]
}

// Proves SPEC §15 (phase B, step B2): one link, end to end, by commands. A
// link name is added and pushed; the admin makes a link
// with `portalgun link generate`; opening it shows the confirmation page and
// uses nothing; confirming sets the session cookie; the session reaches the
// service with blue's three headers and none the client forged; without it
// blue answers 401 and the service sees nothing. An open name beside it is
// untouched.
func TestLinkEndToEnd(t *testing.T) {
	hex32Pattern := regexp.MustCompile(`^[0-9a-f]{32}$`)
	linkPattern := regexp.MustCompile(`^https://` + regexp.QuoteMeta(linkName) + `/\.portalgun/link\?t=([A-Za-z0-9_-]{43})\n$`)
	linkIDPattern := regexp.MustCompile(`link ([0-9a-f]{32}) of `)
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
	// The open name has a listener of its own on the same service: the admin
	// refuses an open name on a protected name's destination (SPEC §6).
	openService := httptest.NewServer(svc)
	t.Cleanup(openService.Close)
	openPort := strconv.Itoa(openService.Listener.Addr().(*net.TCPAddr).Port)
	listen := "127.0.0.1:" + strconv.Itoa(tlsPort)

	// The public host and the pairing, as an operator runs them.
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

	// The link name, owned by svc, and an open name on the same portal and
	// service; each is verified, which pushes it.
	addName := func(name, port string, args ...string) {
		t.Helper()
		label, _, _ := strings.Cut(name, ".")
		out := must(0, append([]string{"open", "private", port, "--name", label}, args...)...)
		prefix := name + ". CAA 0 issue "
		value := ""
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, prefix) {
				value = strings.Trim(strings.TrimPrefix(line, prefix), `"`)
			}
		}
		if value == "" {
			t.Fatalf("open printed no CAA record:\n%s", out)
		}
		dns.publish(name, value)
		must(0, "verify", name)
	}
	addName(linkName, port, "--restricted")
	addName(linkOpenName, openPort, "--open")

	w := &world{t: t}
	browser := w.browser()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer browser.CloseIdleConnections()
	send := func(method, target, body string, header http.Header) (*http.Response, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, target, rd)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for k, v := range header {
			req.Header[k] = v
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, req.URL.Path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	served := func(name string, status int) {
		t.Helper()
		testutil.Eventually(t, 90*time.Second, name+" to be served", func() bool {
			resp, err := browser.Get("https://" + name + "/")
			if err != nil {
				browser.CloseIdleConnections()
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == status
		})
	}
	// A link name answers 401 to a request without a session: that is how
	// it shows it is served; the service hears nothing of it.
	served(linkName, http.StatusUnauthorized)
	served(linkOpenName, http.StatusOK)

	// Proves SPEC §6 ("Proposed for phase N"): the admin makes a link with `portalgun link generate`, which prints the link alone on standard output and its identifier on standard error.
	code, linkOut, linkErr := adminSplit(ctx, env, "link", "generate", linkName)
	m := linkPattern.FindStringSubmatch(linkOut)
	if code != 0 || m == nil {
		t.Fatalf("link generate as the name's account: exit %d, stdout %q, stderr %q", code, linkOut, linkErr)
	}
	token, made := m[1], strings.TrimSpace(linkOut)
	idm := linkIDPattern.FindStringSubmatch(linkErr)
	if idm == nil {
		t.Fatalf("link generate did not print the link's identifier: %q", linkErr)
	}
	linkID := idm[1]
	// The gateway holds the grant; blue receives it a little later.
	testutil.Eventually(t, 60*time.Second, "blue to serve the new link", func() bool {
		resp, _ := send("GET", made, "", nil)
		return resp.StatusCode == http.StatusOK
	})

	// Proves SPEC §7 and §6 ("Before phase B is built", item 1): the state directory stays closed to blue's group and everyone else.
	for _, p := range []string{blueState} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is open to group or others: %v", filepath.Base(p), info.Mode())
		}
	}

	heardBefore := svc.count()
	// Proves SPEC §6: opening a link, twice, shows the confirmation page each time with blue's headers, and uses nothing.
	for range 2 {
		resp, body := send("GET", made, "", nil)
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `<input type="hidden" name="t" value="`+token+`">`) ||
			!strings.Contains(body, `<form method="post" action="/.portalgun/link">`) {
			t.Fatalf("opening the link: %d\n%s", resp.StatusCode, body)
		}
		for k, v := range map[string]string{
			"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
			"Content-Type":            "text/html; charset=utf-8",
			"Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		} {
			if resp.Header.Get(k) != v {
				t.Fatalf("the confirmation page's %s is %q", k, resp.Header.Get(k))
			}
		}
		if resp.Header.Get("X-Portalgun-Answer") != "" {
			t.Fatal("the confirmation page carries X-Portalgun-Answer")
		}
	}

	// Proves SPEC §6: confirming answers 303 to / with the session cookie and its attributes exactly.
	resp, _ := send("POST", "https://"+linkName+"/.portalgun/link", "t="+token, http.Header{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"null"}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("confirming: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	sc := resp.Header.Values("Set-Cookie")
	if len(sc) != 1 {
		t.Fatalf("%d Set-Cookie lines", len(sc))
	}
	value, attrs, _ := strings.Cut(sc[0], "; ")
	cookie, ok := strings.CutPrefix(value, "__Host-portalgun.session=")
	if !ok || len(cookie) != 43 || attrs != "Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Lax" {
		t.Fatalf("the cookie's attributes are %q", attrs)
	}
	if svc.count() != heardBefore {
		t.Fatal("the service heard the exchange")
	}

	// Proves SPEC §6: a request with the session reaches the service with blue's three headers, and none the client forged, in either spelling.
	forged := http.Header{
		"Cookie":              {"__Host-portalgun.session=" + cookie},
		"X-Portalgun-Link":    {"forged"},
		"X-Portalgun_Link":    {"forged"},
		"X-Portalgun-Payload": {"forged"},
		"X-Portalgun_Payload": {"forged"},
		"X-Portalgun-Session": {"forged"},
		"X-Portalgun_Session": {"forged"},
	}
	resp, body := send("GET", "https://"+linkName+"/page", "", forged)
	if resp.StatusCode != http.StatusOK || body != "service at "+linkName {
		t.Fatalf("with the session: %d %q", resp.StatusCode, body)
	}
	got := svc.last(t)
	if v := got.header.Values("X-Portalgun-Link"); len(v) != 1 || v[0] != linkID {
		t.Fatalf("X-Portalgun-Link %q; want the link's identifier", v)
	}
	if v, ok := got.header["X-Portalgun-Payload"]; !ok || len(v) != 1 || v[0] != "" {
		t.Fatalf("X-Portalgun-Payload %q; want one, empty", v)
	}
	if v := got.header.Values("X-Portalgun-Session"); len(v) != 1 || !hex32Pattern.MatchString(v[0]) {
		t.Fatalf("X-Portalgun-Session %q", v)
	}
	for k, v := range got.header {
		if strings.Contains(strings.Join(v, ","), "forged") {
			t.Fatalf("the service heard the forged %s", k)
		}
	}

	// Proves SPEC §6: without the cookie blue answers 401 with X-Portalgun-Answer, and the service hears nothing.
	heardBefore = svc.count()
	resp, body = send("GET", "https://"+linkName+"/page", "", nil)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("X-Portalgun-Answer") != "session-required" ||
		!strings.Contains(body, "A link is needed") {
		t.Fatalf("without the session: %d %q", resp.StatusCode, body)
	}
	// Proves SPEC §6: a link of one use cannot be confirmed a second time.
	resp, body = send("POST", "https://"+linkName+"/.portalgun/link", "t="+token, http.Header{"Sec-Fetch-Site": {"same-origin"}, "Origin": {"null"}})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "This link cannot be used") {
		t.Fatalf("a second confirmation: %d %q", resp.StatusCode, body)
	}
	if svc.count() != heardBefore {
		t.Fatal("the service heard a request without a session")
	}

	// Proves SPEC §6: a WebSocket with the session reaches the service; without it, it is refused.
	ws := func(withCookie bool) error {
		conn, err := w.dialTLS(linkName)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		cfg, err := websocket.NewConfig("wss://"+linkName+"/ws", "https://"+linkName)
		if err != nil {
			t.Fatal(err)
		}
		if withCookie {
			cfg.Header = http.Header{"Cookie": {"__Host-portalgun.session=" + cookie}}
		}
		c, err := websocket.NewClient(cfg, conn)
		if err != nil {
			return err
		}
		defer c.Close()
		var back string
		if err := websocket.Message.Send(c, "hi"); err != nil {
			return err
		}
		return websocket.Message.Receive(c, &back)
	}
	if err := ws(true); err != nil {
		t.Fatalf("a WebSocket with the session: %v", err)
	}
	if !hex32Pattern.MatchString(svc.last(t).header.Get("X-Portalgun-Session")) {
		t.Fatal("the WebSocket reached the service without blue's headers")
	}
	heardBefore = svc.count()
	if err := ws(false); err == nil {
		t.Fatal("a WebSocket without the session was let through")
	}
	if svc.count() != heardBefore {
		t.Fatal("the service heard a WebSocket without a session")
	}

	// Proves SPEC §6: an open name on the same portal passes /.portalgun/link to its service untouched, with no X-Portalgun-* header.
	target := "/.portalgun/link?t=" + token
	resp, body = send("GET", "https://"+linkOpenName+target, "", http.Header{"X-Portalgun-Link": {"forged"}})
	if resp.StatusCode != http.StatusOK || body != "service at "+linkOpenName {
		t.Fatalf("an open name's /.portalgun/link: %d %q", resp.StatusCode, body)
	}
	got = svc.last(t)
	if got.uri != target || got.host != linkOpenName {
		t.Fatalf("the open name's service heard %q on %q", got.uri, got.host)
	}
	for k := range got.header {
		if strings.HasPrefix(strings.ToLower(strings.ReplaceAll(k, "_", "-")), "x-portalgun-") {
			t.Fatalf("the open name's service heard %s", k)
		}
	}
	if resp.Header.Get("X-Portalgun-Answer") != "" || resp.Header.Get("Cache-Control") != "" {
		t.Fatal("blue added its own headers to an open name's answer")
	}

	// Proves AGENTS.md rule 2: blue's log holds neither the token nor the cookie.
	if l := blueLog.String(); strings.Contains(l, token) || strings.Contains(l, cookie) {
		t.Fatal("blue's log holds a secret")
	}
}
