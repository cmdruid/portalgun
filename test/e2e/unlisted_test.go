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
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §6 ("Proposed for phase N"): two unlisted portals under one
// wildcard, each leading to a port of its own, end to end by commands: each
// is served with its own keys and refuses the other's, `status` shows what
// the machine serves, and closing one leaves the other's key working. The
// machine was paired by a program that stated format 1 and has since been
// upgraded, so the admin learns that it reads format 2 only from a report.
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
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: keyDNS{dns}, Transport: far}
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
		code := bluecmd.MainOptions(ctx, opts, args, strings.NewReader(""), &out, &errs)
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
		redcmd.Run(ctx, []string{"run", "--state", redState, "--spool", spool, "--listen", listen,
			"--listen-http", "", "--listen-dns", dnsAddr},
			func(string) string { return "" }, strings.NewReader(""), io.Discard, &redLog)
	}()
	must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	invite := strings.TrimSpace(must(0, "gateway", "show", "red1"))
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	code, pairText, errs := portalBlue("setup", invite, "--agree-tos", "--state", blueState,
		"--authority", authority.DirectoryURL,
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem"))
	if code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, errs)
	}
	// The pairing string as an older portal-blue wrote it, stating format 1
	// alone: this machine has been upgraded since it was paired.
	pair, err := pairing.ParsePair(strings.TrimSpace(pairText))
	if err != nil {
		t.Fatal(err)
	}
	pair.Formats = []int{1}
	oldPair, err := pair.Encode()
	if err != nil {
		t.Fatal(err)
	}
	must(0, "machine", "add", "private", "--gateway", "red1", "--pair", oldPair)
	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, opts, []string{"run", "--state", blueState, "--dial", listen},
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

	doorRE := regexp.MustCompile(`(?m)^([a-z2-7]{26}\.owners\.example\.test)$`)
	const route = "GET,POST:/api/v1/call"

	// w's unlisted portal.
	out = must(0, "open", "--on", "private", "--to", "port:"+strconv.Itoa(wPort), "--access", "key", "--route", route, "--max-body", "1024")
	dm := doorRE.FindStringSubmatch(out)
	if dm == nil {
		t.Fatalf("open printed no unlisted name:\n%s", out)
	}
	wDoor := dm[1]

	browser := (&world{t: t}).browser()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer browser.CloseIdleConnections()
	get := func(target string) (int, string) {
		t.Helper()
		resp, err := browser.Get(target)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	servedAs404 := func(door string) string {
		t.Helper()
		var fixed string
		testutil.Eventually(t, 120*time.Second, door+" to be served", func() bool {
			resp, err := browser.Get("https://" + door + "/")
			if err != nil {
				browser.CloseIdleConnections()
				return false
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			fixed = string(b)
			return resp.StatusCode == http.StatusNotFound
		})
		return fixed
	}
	fixed404 := servedAs404(wDoor)

	keyRE := regexp.MustCompile(`^https://[^/]+/([A-Za-z0-9_-]{43})/api/v1/call\n$`)
	idRE := regexp.MustCompile(`key ([0-9a-f]{32}) of `)
	// newKey makes a key on the admin host and waits until blue serves it.
	newKey := func(door string) string {
		t.Helper()
		code, kout, kerr := adminSplit(ctx, env, "key", "new", door)
		km := keyRE.FindStringSubmatch(kout)
		if code != 0 || km == nil || idRE.FindStringSubmatch(kerr) == nil {
			t.Fatalf("key new %s: exit %d, stdout %q, stderr %q", door, code, kout, kerr)
		}
		testutil.Eventually(t, 60*time.Second, "blue to serve the new key of "+door, func() bool {
			resp, err := browser.Get("https://" + door + "/" + km[1] + "/api/v1/call")
			if err != nil {
				browser.CloseIdleConnections()
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == http.StatusOK
		})
		return km[1]
	}

	// x's unlisted portal. `status` keeps the machine's newest report, which
	// is format 2, so that keys can be made.
	xOpen := []string{"open", "--on", "private", "--to", "port:" + strconv.Itoa(xPort), "--access", "key",
		"--route", route, "--max-body", "1024"}
	testutil.Eventually(t, 60*time.Second, "status to keep a report of the machine", func() bool {
		_, out := run("status")
		return strings.Contains(out, "machine private: newest report made")
	})
	out = must(0, xOpen...)
	dm = doorRE.FindStringSubmatch(out)
	if dm == nil {
		t.Fatalf("open printed no unlisted name:\n%s", out)
	}
	xDoor := dm[1]
	if fixed := servedAs404(xDoor); fixed != fixed404 {
		t.Fatalf("x's portal's refusal %q differs from w's %q", fixed, fixed404)
	}

	// Proves SPEC §6 ("Proposed for phase N"): keys are made once the admin knows the machine reads format 2, and w's key opens w's portal.
	wKey := newKey(wDoor)
	if status, body := get("https://" + wDoor + "/" + wKey + "/api/v1/call"); status != http.StatusOK || body != "service on a socket" {
		t.Fatalf("w's key on w's portal: %d %q", status, body)
	}
	xKey := newKey(xDoor)
	// Proves SPEC §6 ("Proposed for phase N"): each unlisted portal is served with its own key and refuses the other's with the fixed refusal, and the other service hears nothing.
	if status, body := get("https://" + xDoor + "/" + xKey + "/api/v1/call"); status != http.StatusOK || body != "service on a socket" || xSvc.count() == 0 {
		t.Fatalf("x's key on x's portal: %d %q, x's service heard %d", status, body, xSvc.count())
	}
	wHeard, xHeard := wSvc.count(), xSvc.count()
	if status, body := get("https://" + xDoor + "/" + wKey + "/api/v1/call"); status != http.StatusNotFound || body != fixed404 {
		t.Fatalf("w's key on x's portal: %d %q", status, body)
	}
	if status, body := get("https://" + wDoor + "/" + xKey + "/api/v1/call"); status != http.StatusNotFound || body != fixed404 {
		t.Fatalf("x's key on w's portal: %d %q", status, body)
	}
	if wSvc.count() != wHeard || xSvc.count() != xHeard {
		t.Fatal("a service heard a request with the other portal's key")
	}

	// Proves SPEC §6 ("Proposed for phase N"): `status` shows each unlisted portal and the port it leads to.
	testutil.Eventually(t, 60*time.Second, "status to show both unlisted portals", func() bool {
		_, out := run("status")
		return strings.Contains(out, "serves "+wDoor+": port "+strconv.Itoa(wPort)) &&
			strings.Contains(out, "serves "+xDoor+": port "+strconv.Itoa(xPort))
	})

	// Proves SPEC §6 ("Proposed for phase N"): closing x's portal leaves w's key opening w's portal.
	must(0, "close", xDoor)
	testutil.Eventually(t, 60*time.Second, "x's portal to be no longer served", func() bool {
		resp, err := browser.Get("https://" + xDoor + "/" + xKey + "/api/v1/call")
		if err != nil {
			browser.CloseIdleConnections()
			return true
		}
		resp.Body.Close()
		return resp.StatusCode != http.StatusOK
	})
	if status, body := get("https://" + wDoor + "/" + wKey + "/api/v1/call"); status != http.StatusOK || body != "service on a socket" {
		t.Fatalf("w's key after x's portal closed: %d %q", status, body)
	}
	must(0, "revoke", wDoor, "--keys")
	testutil.Eventually(t, 60*time.Second, "w's key to end", func() bool {
		status, _ := get("https://" + wDoor + "/" + wKey + "/api/v1/call")
		return status == http.StatusNotFound
	})
}
