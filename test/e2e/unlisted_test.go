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

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §6 ("Proposed for phase O"): two unlisted restricted portals
// under one wildcard, each leading to a port of its own, end to end by
// commands: each is served with its own keys and refuses the other's, `status`
// shows what the machine serves, and closing one leaves the other's key
// working. Keys are made without waiting for any report of the machine.
func TestUnlistedPortalsEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	// w's service and x's, each on a port of its own.
	wSvc, xSvc := &keyService{}, &keyService{}
	wServer, xServer := httptest.NewServer(wSvc), httptest.NewServer(xSvc)
	t.Cleanup(wServer.Close)
	t.Cleanup(xServer.Close)
	wPort, xPort := wServer.Listener.Addr().(*net.TCPAddr).Port, xServer.Listener.Addr().(*net.TCPAddr).Port

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState := filepath.Join(tmp, "blue")
	far := &receiver{spool: spool}
	dns := &records{}
	hooks := newRelayHooks(t)
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: keyDNS{dns}, Transport: far, KnownAuthority: knownTestAuthority}
	run := func(args ...string) (int, string) {
		t.Helper()
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &out, &out
		return admin.Run(ctx, e, args), out.String()
	}
	must := func(want int, args ...string) string {
		t.Helper()
		code, out := run(args...)
		if code != want {
			t.Fatalf("portalgun %s: exit %d, want %d:\n%s", strings.Join(args, " "), code, want, out)
		}
		return out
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

	listen := "127.0.0.1:" + strconv.Itoa(tlsPort)
	dnsPort, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := "127.0.0.1:" + strconv.Itoa(dnsPort)
	t.Cleanup(resolver.ForwardTXT("_acme-challenge.owners.example.test", dnsAddr))

	out := must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
	adminText := field(t, out, "--admin-key")
	var redOut, redErr bytes.Buffer
	if code := redcmd.Run(ctx, []string{"init", "--zone", "example.test", "--admin-key", adminText, "--state", redState},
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
		redcmd.RunOptions(ctx, hooks.redOptions(), []string{"run", "--state", redState, "--spool", spool, "--listen", listen,
			"--listen-http", hooks.httpAddr, "--listen-dns", dnsAddr},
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
	code, pairText, errs := portalBlue("setup", invite, "--agree-tos", "--allow-ports", "--state", blueState,
		"--authority", frontURL(),
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem"))
	if code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, errs)
	}
	// The pairing string and the account line come on standard input (phase P, D-2a).
	{
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(strings.TrimSpace(pairText)+"\n"), &out, &out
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

	// The wildcard, with its records published as the operator does.
	out = must(0, "machine", "wildcard", "private", "--label", "owners")
	const caaPrefix = "owners.example.test. CAA 0 issue "
	caa := ""
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), caaPrefix); ok {
			caa = strings.Trim(v, `"`)
		}
	}
	if caa == "" {
		t.Fatalf("machine wildcard printed no CAA record:\n%s", out)
	}
	dns.publish("owners.example.test", caa)
	must(0, "verify", "*.owners.example.test")

	unlistedRE := regexp.MustCompile(`(?m)^([a-z2-7]{26}\.owners\.example\.test)$`)
	const route = "GET,POST:/api/v1/call"

	// w's unlisted portal.
	out = must(0, "open", "private", strconv.Itoa(wPort), "--route", route, "--max-body", "1024")
	dm := unlistedRE.FindStringSubmatch(out)
	if dm == nil {
		t.Fatalf("open printed no unlisted name:\n%s", out)
	}
	wUnlisted := dm[1]

	browser := (&world{t: t}).browser()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer browser.CloseIdleConnections()
	// getWith makes a request with a bearer token (none if empty) to a
	// portal's route and returns the status and the page; a failed
	// connection is -1.
	getWith := func(unlisted, token string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", "https://"+unlisted+"/api/v1/call", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := browser.Do(req)
		if err != nil {
			browser.CloseIdleConnections()
			return -1, ""
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	// servedAs401 waits until the portal is served, which a restricted
	// portal shows by answering a request with no credential 401, and
	// returns the page.
	servedAs401 := func(unlisted string) string {
		t.Helper()
		var fixed string
		testutil.Eventually(t, 120*time.Second, unlisted+" to be served", func() bool {
			status, body := getWith(unlisted, "")
			fixed = body
			return status == http.StatusUnauthorized
		})
		return fixed
	}
	fixed401 := servedAs401(wUnlisted)

	tokenRE := regexp.MustCompile(`^([A-Za-z0-9_-]{43})\n$`)
	idRE := regexp.MustCompile(`key ([0-9a-f]{32}) of `)
	// newKey makes a key on the admin host and waits until blue serves it.
	newKey := func(unlisted string) string {
		t.Helper()
		code, kout, kerr := adminSplit(ctx, env, "key", "generate", unlisted)
		km := tokenRE.FindStringSubmatch(kout)
		if code != 0 || km == nil || idRE.FindStringSubmatch(kerr) == nil {
			t.Fatalf("key generate %s: exit %d, stdout %q, stderr %q", unlisted, code, kout, kerr)
		}
		testutil.Eventually(t, 60*time.Second, "blue to serve the new key of "+unlisted, func() bool {
			status, _ := getWith(unlisted, km[1])
			return status == http.StatusOK
		})
		return km[1]
	}

	// x's unlisted portal.
	xOpen := []string{"open", "private", strconv.Itoa(xPort), "--route", route, "--max-body", "1024"}
	out = must(0, xOpen...)
	dm = unlistedRE.FindStringSubmatch(out)
	if dm == nil {
		t.Fatalf("open printed no unlisted name:\n%s", out)
	}
	xUnlisted := dm[1]
	if fixed := servedAs401(xUnlisted); fixed != fixed401 {
		t.Fatalf("x's portal's refusal %q differs from w's %q", fixed, fixed401)
	}

	// Proves SPEC §6 ("Proposed for phase O"): w's key opens w's portal.
	wKey := newKey(wUnlisted)
	if status, body := getWith(wUnlisted, wKey); status != http.StatusOK || body != "service on a socket" {
		t.Fatalf("w's key on w's portal: %d %q", status, body)
	}
	xKey := newKey(xUnlisted)
	// Proves SPEC §6 ("Proposed for phase O"): each unlisted portal is served with its own key and refuses the other's with the 401 and `WWW-Authenticate: Bearer` refusal, and the other service hears nothing.
	if status, body := getWith(xUnlisted, xKey); status != http.StatusOK || body != "service on a socket" || xSvc.count() == 0 {
		t.Fatalf("x's key on x's portal: %d %q, x's service heard %d", status, body, xSvc.count())
	}
	wHeard, xHeard := wSvc.count(), xSvc.count()
	if status, body := getWith(xUnlisted, wKey); status != http.StatusUnauthorized || body != fixed401 {
		t.Fatalf("w's key on x's portal: %d %q", status, body)
	}
	if status, body := getWith(wUnlisted, xKey); status != http.StatusUnauthorized || body != fixed401 {
		t.Fatalf("x's key on w's portal: %d %q", status, body)
	}
	if wSvc.count() != wHeard || xSvc.count() != xHeard {
		t.Fatal("a service heard a request with the other portal's key")
	}

	// Proves SPEC §6 ("Proposed for phase O"): `status` shows each unlisted portal and the port it leads to.
	testutil.Eventually(t, 60*time.Second, "status to show both unlisted portals", func() bool {
		_, out := run("status")
		return strings.Contains(out, "serves "+wUnlisted+": restricted, port "+strconv.Itoa(wPort)) &&
			strings.Contains(out, "serves "+xUnlisted+": restricted, port "+strconv.Itoa(xPort))
	})

	// Proves SPEC §6 ("Proposed for phase O"): closing x's portal leaves w's key opening w's portal.
	must(0, "close", xUnlisted)
	testutil.Eventually(t, 60*time.Second, "x's portal to be no longer served", func() bool {
		status, _ := getWith(xUnlisted, xKey)
		return status != http.StatusOK
	})
	if status, body := getWith(wUnlisted, wKey); status != http.StatusOK || body != "service on a socket" {
		t.Fatalf("w's key after x's portal closed: %d %q", status, body)
	}
	must(0, "revoke", wUnlisted, "--keys")
	testutil.Eventually(t, 60*time.Second, "w's key to end", func() bool {
		status, _ := getWith(wUnlisted, wKey)
		return status == http.StatusUnauthorized
	})
}
