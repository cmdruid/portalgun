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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// endWorld is a lifeWorld whose admin commands the test runs too.
type endWorld struct {
	*lifeWorld
	// portalgun runs an admin command and fails the test unless it exits
	// with want; it returns what the command printed.
	portalgun func(want int, args ...string) string
	// addName adds the link name owned by svc and verifies it, which
	// pushes it.
	addName func()
}

// startEndWorld builds the whole system on loopback as an operator would,
// as startLifeWorld does, and keeps the admin's commands for the test.
func startEndWorld(t *testing.T) *endWorld {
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
	accounts := "root:x:0:0:root:/root:/bin/sh\nsvc:x:" + strconv.Itoa(svcUID) + ":" + strconv.Itoa(svcUID) + "::/home/svc:/bin/sh\n"
	kernel := &svcKernel{}
	opts := bluecmd.Options{
		Caller: func(c *net.UnixConn) (control.Caller, bool) {
			if v := playing.Load(); v >= 0 {
				return control.Caller{UID: uint32(v)}, true
			}
			return control.PeerCaller(c)
		},
		AccountFile:  func() ([]byte, error) { return []byte(accounts), nil },
		Sockets:      kernel.sockets,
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

	out := must(0, "red", "init", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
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
	must(0, "red", "init", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	invite := strings.TrimSpace(must(0, "red", "show", "red1"))
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	code, pair, errs := portalBlue(-1, "init", invite, "--agree-tos", "--state", blueState,
		"--authority", authority.DirectoryURL,
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem"))
	if code != 0 {
		t.Fatalf("portal-blue init: exit %d: %s", code, errs)
	}
	must(0, "blue", "add", "private", "--red", "red1", "--pair", strings.TrimSpace(pair))
	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, opts, []string{"run", "--state", blueState, "--socket", socket, "--dial", listen},
			strings.NewReader(""), io.Discard, &blueLog)
	}()

	w := &world{t: t}
	browser := w.browser()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(browser.CloseIdleConnections)
	addName := func() {
		t.Helper()
		out := must(0, "name", "add", lifeName, "--blue", "private", "--port", port, "--mode", "link", "--account", "svc:"+strconv.Itoa(svcUID))
		prefix, value := lifeName+". CAA 0 issue ", ""
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, prefix) {
				value = strings.Trim(strings.TrimPrefix(line, prefix), `"`)
			}
		}
		if value == "" {
			t.Fatalf("name add printed no CAA record:\n%s", out)
		}
		dns.publish(lifeName, value)
		must(0, "name", "verify", lifeName)
	}
	addName()
	l := &lifeWorld{t: t, w: w, svc: svc, socket: socket, browser: browser, blue: portalBlue}
	l.waitServed()
	return &endWorld{lifeWorld: l, portalgun: must, addName: addName}
}

// waitServed waits until the link name is served: it answers 401 to a
// request without a session.
func (l *lifeWorld) waitServed() {
	l.t.Helper()
	testutil.Eventually(l.t, 90*time.Second, lifeName+" to be served", func() bool {
		resp, err := l.browser.Get("https://" + lifeName + "/")
		if err != nil {
			l.browser.CloseIdleConnections()
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusUnauthorized
	})
}

// dead fails the test unless, within the deadline, the session's cookie gets
// 401 and the link's token the page for a link that cannot be used.
func (l *lifeWorld) dead(what, token, cookie string) {
	l.t.Helper()
	testutil.Eventually(l.t, 60*time.Second, what+": the session ended", func() bool {
		// The name may be unserved for a moment between two pushes: a
		// request that finds no connection is tried again.
		req, err := http.NewRequest("GET", "https://"+lifeName+"/page", nil)
		if err != nil {
			l.t.Fatal(err)
		}
		req.Header.Set("Cookie", lifeCookie+"="+cookie)
		c := l.client()
		resp, err := c.Do(req)
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusUnauthorized
	})
	resp, body := l.send(l.client(), "GET", "/.portalgun/link?t="+token, "", "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "This link cannot be used") {
		l.t.Fatalf("%s: the link's token: %d %q", what, resp.StatusCode, body)
	}
}

// Proves SPEC §6 ("a change to the name ends its links"), end to end by the
// real commands: `portalgun link revoke --all <name>` pushes a raised
// generation, after which the session's WebSocket ends, its cookie gets
// 401, the link's token gets the page for a link that cannot be used,
// `portal-blue link list` shows nothing, and a link made afterwards works.
// Then `portalgun name rm` and `name add` again with the same values, and
// verified: the links and sessions made before are dead after the push.
func TestLinkEndByGrantEndToEnd(t *testing.T) {
	e := startEndWorld(t)

	// a. `link revoke --all` on the admin host.
	unused, _ := e.newLink()
	token, _ := e.newLink()
	cookie, _, _ := e.confirm(e.client(), token)
	if cookie == "" {
		t.Fatal("the confirmation was refused")
	}
	ws := e.openWSAs(cookie)
	e.portalgun(0, "link", "revoke", "--all", lifeName)
	// Proves SPEC §6: the admin's `link revoke --all` ends the name's open WebSocket once its push arrives.
	readEnds(t, ws, 60*time.Second, "the WebSocket after `portalgun link revoke --all`")
	// Proves SPEC §6: after it, the session's cookie gets 401 and the link's token the page for a link that cannot be used.
	e.dead("link revoke --all", unused, cookie)
	// Proves SPEC §6 and §9: `portal-blue link list` then shows nothing.
	if lines := e.list(); len(lines) != 0 {
		t.Fatalf("link list after the admin's revocation: %q", lines)
	}
	// Proves SPEC §6: a link made afterwards works.
	freshToken, _ := e.newLink()
	fresh, _, _ := e.confirm(e.client(), freshToken)
	if fresh == "" {
		t.Fatal("a link made after the revocation was refused")
	}
	if resp, body := e.send(e.client(), "GET", "/page", "", fresh); resp.StatusCode != http.StatusOK || body != "service at "+lifeName {
		t.Fatalf("a link made after the revocation: %d %q", resp.StatusCode, body)
	}

	// b. The name removed and added again with the same values.
	unusedB, _ := e.newLink()
	e.portalgun(0, "name", "rm", lifeName)
	e.addName()
	e.waitServed()
	// Proves SPEC §6: a name removed and added again with the same values starts with no links: the old link and session are dead.
	e.dead("name rm and add", unusedB, fresh)
	if lines := e.list(); len(lines) != 0 {
		t.Fatalf("link list after the name returned: %q", lines)
	}
}
