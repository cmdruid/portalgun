package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// otherUID is the account x of TestUnlistedOwnersEndToEnd: an account other
// than the wildcard's, which the test plays.
const otherUID = 4323

// keptReceiver is a receiver that keeps every file pushed through it.
type keptReceiver struct {
	*receiver
	mu    sync.Mutex
	files [][]byte
}

func (r *keptReceiver) Push(ctx context.Context, dest, expect string, file []byte) ([]byte, error) {
	r.mu.Lock()
	r.files = append(r.files, bytes.Clone(file))
	r.mu.Unlock()
	return r.receiver.Push(ctx, dest, expect, file)
}

func (r *keptReceiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.files)
}

func (r *keptReceiver) last() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.files) == 0 {
		return nil
	}
	return r.files[len(r.files)-1]
}

// Proves SPEC §6 ("Proposed for phase M"): two unlisted portals under one
// wildcard, of two accounts, end to end by commands. The wildcard is the
// account w's (svc); one unlisted portal is w's and the other is account
// x's. Blue runs as the test's own account, which sees every portal, so w
// and x are played: each portal leads to a port whose accepting process the
// kernel's stand-in names as the portal's account. (A socket destination
// cannot be used here: blue checks the socket file's real owner, and the
// directory of sockets must be blue's own account's, so with one real
// account a socket portal could only be blue's own.) The machine was paired
// by a program that stated format 1 and has since been upgraded, so the
// admin learns that it reads format 2 only from a report.
func TestUnlistedOwnersEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	passwd := "root:x:0:0:root:/root:/bin/sh\n" +
		"svc:x:" + strconv.Itoa(svcUID) + ":" + strconv.Itoa(svcUID) + "::/home/svc:/bin/sh\n" +
		"xacct:x:" + strconv.Itoa(otherUID) + ":" + strconv.Itoa(otherUID) + "::/home/x:/bin/sh\n" +
		"bystander:x:" + strconv.Itoa(bystanderUID) + ":" + strconv.Itoa(bystanderUID) + "::/home/b:/bin/sh\n"

	// w's service and x's, each on a port of its own.
	wSvc, xSvc := &keyService{}, &keyService{}
	wServer, xServer := httptest.NewServer(wSvc), httptest.NewServer(xSvc)
	t.Cleanup(wServer.Close)
	t.Cleanup(xServer.Close)
	wPort, xPort := wServer.Listener.Addr().(*net.TCPAddr).Port, xServer.Listener.Addr().(*net.TCPAddr).Port

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState, socket := filepath.Join(tmp, "blue"), filepath.Join(tmp, "run", "control.sock")
	if err := os.Mkdir(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	far := &keptReceiver{receiver: &receiver{spool: spool}}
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

	var playing atomic.Int64
	playing.Store(-1)
	opts := bluecmd.Options{
		Caller: func(c *net.UnixConn) (control.Caller, bool) {
			if v := playing.Load(); v >= 0 {
				return control.Caller{UID: uint32(v)}, true
			}
			return control.PeerCaller(c)
		},
		AccountFile: func() ([]byte, error) { return []byte(passwd), nil },
		// The kernel's answer for a port: w's service is w's, x's is x's,
		// anything else root's.
		PeerOf: func(local, remote netip.AddrPort) (blue.Peer, error) {
			var uid uint32
			switch int(remote.Port()) {
			case wPort:
				uid = svcUID
			case xPort:
				uid = otherUID
			}
			return blue.Peer{State: blue.TCPEstablished, UID: uid, Inode: 1, Src: remote, Dst: local}, nil
		},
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
	adminKey, err := signed.ParsePublicKey(signed.ECDSAP256, adminText)
	if err != nil {
		t.Fatal(err)
	}
	redKey, err := signed.ParsePublicKey(signed.Ed25519, tunnelKey)
	if err != nil {
		t.Fatal(err)
	}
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
	code, pairText, errs := portalBlue(-1, "setup", invite, "--agree-tos", "--state", blueState,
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
		bluecmd.MainOptions(ctx, opts, []string{"run", "--state", blueState, "--control", socket, "--dial", listen},
			strings.NewReader(""), io.Discard, &blueLog)
	}()

	// The wildcard, w's, with its records published as the operator does.
	out = must(0, "machine", "wildcard", "private", "--label", "owners", "--account", "svc:"+strconv.Itoa(svcUID))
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

	// lastGrant is the machine's grant in the last file pushed.
	lastGrant := func() *grant.Grant {
		t.Helper()
		p, err := grant.OpenPushed(far.last(), adminKey, redKey)
		if err != nil {
			t.Fatalf("the last pushed file: %v", err)
		}
		for _, pg := range p.Grants {
			if pg.Grant.Portal == "private" {
				return pg.Grant
			}
		}
		t.Fatal("the last pushed file has no grant of the machine")
		return nil
	}
	doorRE := regexp.MustCompile(`(?m)^([a-z2-7]{26}\.owners\.example\.test)$`)
	const route = "GET,POST:/api/v1/call"

	// w's unlisted portal, with no --account: the wildcard's account.
	out = must(0, "open", "--on", "private", "--to", "port:"+strconv.Itoa(wPort), "--access", "key", "--route", route, "--max-body", "1024")
	dm := doorRE.FindStringSubmatch(out)
	if dm == nil {
		t.Fatalf("open printed no unlisted name:\n%s", out)
	}
	wDoor := dm[1]
	// Proves SPEC §6 ("Proposed for phase M"): a grant whose unlisted portals are all the wildcard's account's is written in format 1, with no account on the entry.
	if g := lastGrant(); g.Format != 1 {
		t.Fatalf("the grant with w's portal alone is format %d", g.Format)
	}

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
	idRE := regexp.MustCompile(`key ([0-9a-f]{32}), expires `)
	newKey := func(as int64, door string) (key, id string) {
		t.Helper()
		code, kout, kerr := portalBlue(as, "key", "new", door, "--control", socket)
		km, im := keyRE.FindStringSubmatch(kout), idRE.FindStringSubmatch(kerr)
		if code != 0 || km == nil || im == nil {
			t.Fatalf("key new %s as %d: exit %d, stdout %q, stderr %q", door, as, code, kout, kerr)
		}
		return km[1], im[1]
	}
	wKey, _ := newKey(svcUID, wDoor)
	if status, body := get("https://" + wDoor + "/" + wKey + "/api/v1/call"); status != http.StatusOK || body != "service on a socket" {
		t.Fatalf("w's key on w's portal: %d %q", status, body)
	}

	// x's unlisted portal, before the admin has seen a report of the
	// machine: it holds only the pairing string's format 1.
	xOpen := []string{"open", "--on", "private", "--to", "port:" + strconv.Itoa(xPort), "--access", "key",
		"--route", route, "--max-body", "1024", "--account", "xacct:" + strconv.Itoa(otherUID)}
	listBefore, pushesBefore := must(0, "list"), far.count()
	// Proves SPEC §6 ("Proposed for phase M"): an `open` that would make the machine's grant need format 2 while the admin knows only that the machine reads format 1 is refused with the fixed words naming the machine, and nothing is recorded or pushed.
	if code, out := run(xOpen...); code != 1 || out != "portalgun: refused: portal-blue on private does not read this yet: upgrade it, then run portalgun status\n" {
		t.Fatalf("open for x before status: exit %d, %q", code, out)
	}
	if l := must(0, "list"); l != listBefore || far.count() != pushesBefore {
		t.Fatalf("a refused open changed something: pushes %d to %d, list\n%s\nwas\n%s", pushesBefore, far.count(), l, listBefore)
	}

	// `status` keeps the machine's newest report, which is format 2.
	testutil.Eventually(t, 60*time.Second, "status to keep a report of the machine", func() bool {
		_, out := run("status")
		return strings.Contains(out, "machine private: newest report made")
	})
	// Proves SPEC §6 ("Proposed for phase M"): once `status` has kept the machine's format-2 report, the same `open` is accepted, and the grant becomes format 2 with x's account on x's entry and none on w's.
	out = must(0, xOpen...)
	dm = doorRE.FindStringSubmatch(out)
	if dm == nil {
		t.Fatalf("open printed no unlisted name:\n%s", out)
	}
	xDoor := dm[1]
	g := lastGrant()
	accounts := map[string]*grant.Account{}
	for _, e := range g.Entries {
		accounts[e.Name] = e.Account
	}
	if g.Format != 2 || g.OldestFormat != 1 || accounts[xDoor] == nil || accounts[xDoor].UID != otherUID || accounts[xDoor].Name != "xacct" ||
		accounts[wDoor] == nil || accounts[wDoor].UID != svcUID {
		t.Fatalf("the grant with x's portal: format %d, oldest %d, entries %+v", g.Format, g.OldestFormat, g.Entries)
	}
	if fixed := servedAs404(xDoor); fixed != fixed404 {
		t.Fatalf("x's portal's refusal %q differs from w's %q", fixed, fixed404)
	}

	// Proves SPEC §6 ("Proposed for phase M"): w's key, made under the format-1 grant, still opens w's portal under the format-2 grant.
	if status, body := get("https://" + wDoor + "/" + wKey + "/api/v1/call"); status != http.StatusOK || body != "service on a socket" {
		t.Fatalf("w's key after the grant became format 2: %d %q", status, body)
	}
	xKey, xKeyID := newKey(otherUID, xDoor)
	// Proves SPEC §6 ("Proposed for phase M"): each unlisted portal is served with its own account's key and refuses the other's with the fixed refusal, and the other service hears nothing.
	if status, body := get("https://" + xDoor + "/" + xKey + "/api/v1/call"); status != http.StatusOK || body != "service on a socket" || xSvc.count() != 1 {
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

	// Proves SPEC §6 ("Proposed for phase M"): `portal-blue portals` shows each unlisted portal to its own account only: the wildcard's account does not see x's, and x does not see w's.
	if code, pout, perr := portalBlue(svcUID, "portals", "--control", socket); code != 0 || !strings.Contains(pout, wDoor) || strings.Contains(pout, xDoor) {
		t.Fatalf("portals as w: exit %d, %q, %q", code, pout, perr)
	}
	if code, pout, perr := portalBlue(otherUID, "portals", "--control", socket); code != 0 || !strings.Contains(pout, xDoor) || strings.Contains(pout, wDoor) {
		t.Fatalf("portals as x: exit %d, %q, %q", code, pout, perr)
	}

	// Proves SPEC §6 ("Proposed for phase M"): the wildcard's account may not make, list or revoke keys of another account's unlisted portal, and is answered exactly as for a name that does not exist.
	missing := strings.Repeat("a", 26) + ".owners.example.test"
	same := func(what string, args func(door string) []string) {
		t.Helper()
		c1, o1, e1 := portalBlue(svcUID, args(xDoor)...)
		c2, o2, e2 := portalBlue(svcUID, args(missing)...)
		o1, e1 = strings.ReplaceAll(o1, xDoor, "NAME"), strings.ReplaceAll(e1, xDoor, "NAME")
		o2, e2 = strings.ReplaceAll(o2, missing, "NAME"), strings.ReplaceAll(e2, missing, "NAME")
		if c1 == 0 || c1 != c2 || o1 != o2 || e1 != e2 {
			t.Fatalf("%s as w: x's portal gives exit %d %q %q, a missing name exit %d %q %q", what, c1, o1, e1, c2, o2, e2)
		}
	}
	same("key new", func(d string) []string { return []string{"key", "new", d, "--control", socket} })
	same("key list", func(d string) []string { return []string{"key", "list", d, "--control", socket} })
	same("key revoke", func(d string) []string { return []string{"key", "revoke", d, xKeyID, "--control", socket} })
	if status, _ := get("https://" + xDoor + "/" + xKey + "/api/v1/call"); status != http.StatusOK {
		t.Fatalf("x's key after w's attempts: %d", status)
	}

	// Proves SPEC §6 ("Proposed for phase M"): closing x's portal returns the grant to format 1, and w's key still opens w's portal.
	must(0, "close", xDoor)
	if g := lastGrant(); g.Format != 1 {
		t.Fatalf("the grant after x's portal closed is format %d", g.Format)
	}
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
		t.Fatalf("w's key after the grant returned to format 1: %d %q", status, body)
	}
}
