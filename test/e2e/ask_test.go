package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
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
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/hello"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/sockpath"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// askerUID is the account alice of TestAskEndToEnd, which the test plays.
const askerUID = 4324

// Proves SPEC §6 ("Proposed for phase M"): an account asks for an unlisted
// portal with key access to a service on a socket named after it, the admin
// lists and approves the request, and the account makes a key that reaches
// its service, end to end by commands.
//
// What is real: the admin, red and blue as the programs run them; the
// control socket, its requests and answers; the directory of sockets, made
// by this test as the installation makes it (owned by blue's account, mode
// 3733); the service's socket files in it and the service accepting on
// them; the kernel's answers about who accepts on a socket (asked by
// netlink), and the files' owners (lstat).
//
// What is played: the accounts. This process has one real account, which
// must be blue's own (it owns the directory of sockets), and blue's own
// account may not ask. So the account file names a second account, alice
// (askerUID), the control socket's caller is named by the test as in the
// other end-to-end tests, and every account number blue reads of a socket
// destination, the file's owner and the accepting process's owner, is
// passed through bluecmd.Options.SocketUIDs, which turns this process's
// number into alice's as a user namespace would. Nothing else is
// translated: the stray-socket look sees the files' real owner.
func TestAskEndToEnd(t *testing.T) {
	me := os.Getuid()
	if me == 0 {
		t.Skip("the socket's owner must not be root")
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	sockDir, err := os.MkdirTemp("", "pga")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	if err := os.Chmod(sockDir, sockpath.DirMode|os.ModeSetgid|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	facts, err := sockpath.Lstat(sockDir)
	if err != nil {
		t.Fatal(err)
	}
	if facts.Perm != sockpath.DirMode {
		t.Skipf("the directory's mode cannot be set to 3733 here (%o)", facts.Perm)
	}
	other := int(facts.GID) + 1
	passwd := "root:x:0:0:root:/root:/bin/sh\n" +
		"svc:x:" + strconv.Itoa(me) + ":" + strconv.Itoa(other) + "::/home/svc:/bin/sh\n" +
		"alice:x:" + strconv.Itoa(askerUID) + ":" + strconv.Itoa(askerUID) + "::/home/alice:/bin/sh\n" +
		"bystander:x:" + strconv.Itoa(bystanderUID) + ":" + strconv.Itoa(bystanderUID) + "::/home/b:/bin/sh\n"
	group := "root:x:0:\nsock:x:" + strconv.Itoa(int(facts.GID)) + ":\nsvc:x:" + strconv.Itoa(other) + ":\n"

	// alice's two services, each on a socket named after her.
	serve := func(name string, h http.Handler) {
		t.Helper()
		ln, err := hello.ListenSocket(filepath.Join(sockDir, name+".sock"))
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { srv.Close() })
	}
	svc := &keyService{}
	serve("alice-api", svc)
	serve("alice-two", &keyService{})

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState, socket := filepath.Join(tmp, "blue"), filepath.Join(tmp, "run", "control.sock")
	if err := os.Mkdir(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	far := &keptReceiver{receiver: &receiver{spool: spool}}
	dns := &records{}
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: keyDNS{dns}, Transport: far}
	// portalgun runs the admin with stdin as its standard input and returns
	// its exit status, standard output and standard error.
	portalgun := func(stdin string, args ...string) (int, string, string) {
		t.Helper()
		var out, errs bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(stdin), &out, &errs
		return admin.Run(ctx, e, args), out.String(), errs.String()
	}
	must := func(want int, args ...string) string {
		t.Helper()
		code, out, errs := portalgun("", args...)
		if code != want {
			t.Fatalf("portalgun %s: exit %d, want %d:\n%s%s", strings.Join(args, " "), code, want, out, errs)
		}
		return out + errs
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
		GroupFile:   func() ([]byte, error) { return []byte(group), nil },
		SocketDir:   sockDir,
		// UnixPeerOf is left nil: the real kernel is asked who accepted the
		// connection. Only the number it gives, and the socket file's
		// owner's, is turned from this process's account into alice's.
		SocketUIDs: func(uid uint32) uint32 {
			if uid == uint32(me) {
				return askerUID
			}
			return uid
		},
		ConfirmAfter: quickConfirm,
	}
	portalBlue := func(as int64, args ...string) (int, string, string) {
		t.Helper()
		playing.Store(as)
		defer playing.Store(-1)
		var out, errs bytes.Buffer
		code := bluecmd.MainOptions(ctx, opts, append(args, "--control", socket), strings.NewReader(""), &out, &errs)
		return code, out.String(), errs.String()
	}

	listen := "127.0.0.1:" + strconv.Itoa(tlsPort)
	dnsPort, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := "127.0.0.1:" + strconv.Itoa(dnsPort)
	t.Cleanup(resolver.ForwardTXT("_acme-challenge.asks.example.test", dnsAddr))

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
	playing.Store(-1)
	var setupOut, setupErr bytes.Buffer
	if code := bluecmd.MainOptions(ctx, opts, []string{"setup", invite, "--agree-tos", "--state", blueState,
		"--authority", authority.DirectoryURL,
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")},
		strings.NewReader(""), &setupOut, &setupErr); code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, setupErr.String())
	}
	must(0, "machine", "add", "private", "--gateway", "red1", "--pair", strings.TrimSpace(setupOut.String()))
	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, opts, []string{"run", "--state", blueState, "--control", socket, "--dial", listen},
			strings.NewReader(""), io.Discard, &blueLog)
	}()

	out = must(0, "machine", "wildcard", "private", "--label", "asks", "--account", "svc:"+strconv.Itoa(me))
	const caaPrefix = "asks.example.test. CAA 0 issue "
	caa := ""
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), caaPrefix); ok {
			caa = strings.Trim(v, `"`)
		}
	}
	if caa == "" {
		t.Fatalf("machine wildcard printed no CAA record:\n%s", out)
	}
	dns.publish("asks.example.test", caa)
	must(0, "verify", "*.asks.example.test")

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
	// Blue asks with the wildcard only once it holds a grant that has one.
	testutil.Eventually(t, 60*time.Second, "blue to hold the grant with the wildcard", func() bool {
		_, pout, _ := portalBlue(askerUID, "portals")
		return strings.Contains(pout, "serial "+strconv.FormatInt(lastGrant().Serial, 10)+",")
	})

	// requestLines is the admin's `requests`, its lines, once they are
	// exactly want lines.
	requestLines := func(want int) []string {
		t.Helper()
		var got []string
		testutil.Eventually(t, 60*time.Second, "requests to list "+strconv.Itoa(want), func() bool {
			code, rout, _ := portalgun("", "requests")
			got = nil
			for _, l := range strings.Split(rout, "\n") {
				if l != "" {
					got = append(got, l)
				}
			}
			return code == 0 && len(got) == want
		})
		return got
	}

	// Proves SPEC §6 ("Proposed for phase M", R-10): `ask` for a socket not named after the asking account is refused with the fixed text, and nothing reaches the admin.
	const notNamed = "portal-blue: a socket asked for must be named after the account that asks, <account> or <account>-<more>, and not after a longer account's name\n"
	if code, aout, aerr := portalBlue(askerUID, "ask", "--to", "socket:svc-x", "--access", "key", "--route", "POST:/api/v1/call"); code != 1 || aout != "" || aerr != notNamed {
		t.Fatalf("ask for another account's socket name: exit %d, %q, %q", code, aout, aerr)
	}
	// Proves SPEC §6 ("Proposed for phase M", R-10): another account asking for a socket named after alice is refused with the same text.
	if code, aout, aerr := portalBlue(bystanderUID, "ask", "--to", "socket:alice-api", "--access", "key", "--route", "POST:/api/v1/call"); code != 1 || aout != "" || aerr != notNamed {
		t.Fatalf("ask by another account for alice's socket: exit %d, %q, %q", code, aout, aerr)
	}
	// Proves SPEC §6 ("Proposed for phase M"): `ask` for an unlisted portal with public access is refused with the fixed text.
	if code, aout, aerr := portalBlue(askerUID, "ask", "--to", "socket:alice-api", "--access", "public"); code == 0 || aout != "" ||
		aerr != "portal-blue: an unlisted portal cannot have public access: an unlisted name is not a credential\n" {
		t.Fatalf("ask unlisted public: exit %d, %q, %q", code, aout, aerr)
	}

	// Proves SPEC §6 ("Proposed for phase M"): an account asks with no --name for an unlisted portal with key access to its socket and a route, and is told `requested an unlisted portal: <id>` and the next step.
	askRE := regexp.MustCompile(`^requested an unlisted portal: ([0-9a-f]{32})\n$`)
	code, aout, aerr := portalBlue(askerUID, "ask", "--to", "socket:alice-api", "--access", "key", "--route", "POST:/api/v1/call")
	am := askRE.FindStringSubmatch(aout)
	if code != 0 || am == nil || !strings.Contains(aerr, "`portalgun approve <machine>/"+am[1][:8]+"`") {
		t.Fatalf("ask: exit %d, %q, %q", code, aout, aerr)
	}
	id := am[1]

	// Proves SPEC §6 ("Proposed for phase M"): a second request of the account for the same destination is refused.
	if code, aout, aerr := portalBlue(askerUID, "ask", "--to", "socket:alice-api", "--access", "link"); code != 1 || aout != "" ||
		aerr != "portal-blue: that portal, or a portal for the same destination by this account, has already been asked for, and the request is pending: withdraw this account's own with portal-blue ask --cancel <id>, or wait for the admin\n" {
		t.Fatalf("a second ask for the same socket: exit %d, %q, %q", code, aout, aerr)
	}

	// A second request, to be withdrawn.
	code, aout, aerr = portalBlue(askerUID, "ask", "--to", "socket:alice-two", "--access", "link")
	am = askRE.FindStringSubmatch(aout)
	if code != 0 || am == nil {
		t.Fatalf("the second ask: exit %d, %q, %q", code, aout, aerr)
	}
	id2 := am[1]

	// Proves SPEC §6 ("Proposed for phase M"): `requests` lists each request with every column, <machine>/<id8>, `unlisted`, the socket, the access, the route or `-`, <account>:<uid> and the time made; a refused ask is not among them.
	lineRE := func(id, socket, access, route string) *regexp.Regexp {
		return regexp.MustCompile(`^private/` + id[:8] + `\tunlisted\tsocket ` + socket + `\t` + access + `\t` + regexp.QuoteMeta(route) +
			`\talice:` + strconv.Itoa(askerUID) + `\tmade \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`)
	}
	listed := requestLines(2)
	want1, want2 := lineRE(id, "alice-api", "key", "POST /api/v1/call"), lineRE(id2, "alice-two", "link", "-")
	if !(want1.MatchString(listed[0]) && want2.MatchString(listed[1])) && !(want1.MatchString(listed[1]) && want2.MatchString(listed[0])) {
		t.Fatalf("requests:\n%s", strings.Join(listed, "\n"))
	}

	// Proves SPEC §6 ("Proposed for phase M"): `ask --cancel <id8>` withdraws the account's own request, and it leaves the admin's `requests`.
	if code, cout, cerr := portalBlue(askerUID, "ask", "--cancel", id2[:8]); code != 0 || cout != "request "+id2[:8]+" withdrawn\n" {
		t.Fatalf("ask --cancel: exit %d, %q, %q", code, cout, cerr)
	}
	if listed = requestLines(1); !want1.MatchString(listed[0]) {
		t.Fatalf("requests after the cancel:\n%s", listed[0])
	}

	// approve shows these lines, in this order, before it asks.
	shown := []string{
		"machine: private",
		"request: " + id + ", made ",
		"account: alice (" + strconv.Itoa(askerUID) + ")",
		"leads to: socket alice-api",
		"portal: unlisted (a random name will be made)",
		"access: key",
		"route: POST /api/v1/call",
		"body limit: 1048576 bytes",
		"longest key life: 90d",
	}
	checkShown := func(what, aout string) []string {
		t.Helper()
		got := strings.Split(aout, "\n")
		if len(got) < len(shown) {
			t.Fatalf("%s printed:\n%s", what, aout)
		}
		for i, w := range shown {
			if got[i] != w && !(strings.HasSuffix(w, "made ") && strings.HasPrefix(got[i], w)) {
				t.Fatalf("%s: line %d is %q, want %q; printed:\n%s", what, i+1, got[i], w, aout)
			}
		}
		return got[len(shown):]
	}

	// Proves SPEC §6 ("Proposed for phase M"): `approve` shows every line of what it would sign and asks; answered n on standard input it says it did not approve, exits 1 and changes nothing.
	listBefore, pushesBefore := must(0, "list"), far.count()
	code, nout, nerr := portalgun("n\n", "approve", "private/"+id[:8], "--key-max-ttl", "90d")
	if rest := checkShown("approve answered n", nout); code != 1 || strings.Join(rest, "\n") != "Sign and publish? [y/N] \n" || nerr != "not approved\n" {
		t.Fatalf("approve answered n: exit %d, %q, %q", code, nout, nerr)
	}
	if l := must(0, "list"); l != listBefore || far.count() != pushesBefore {
		t.Fatalf("approve answered n changed something: pushes %d to %d, list\n%s\nwas\n%s", pushesBefore, far.count(), l, listBefore)
	}

	// Proves SPEC §6 ("Proposed for phase M"): `approve <machine>/<id8> --key-max-ttl 90d` answered y on standard input opens an unlisted portal of the asking account and prints `opened <name>`.
	code, yout, yerr := portalgun("y\n", "approve", "private/"+id[:8], "--key-max-ttl", "90d")
	rest := checkShown("approve answered y", yout)
	doorRE := regexp.MustCompile(`^opened ([a-z2-7]{26}\.asks\.example\.test)$`)
	var dm []string
	if len(rest) > 1 && rest[0] == "Sign and publish? [y/N] " {
		dm = doorRE.FindStringSubmatch(rest[1])
	}
	if code != 0 || dm == nil {
		t.Fatalf("approve answered y: exit %d, %q, %q", code, yout, yerr)
	}
	door := dm[1]
	// Proves SPEC §6 ("Proposed for phase M", R-3): the grant's entry for the portal carries the asking account, the request's identifier, its socket, its route and the longest key life.
	var entry *grant.Entry
	g := lastGrant()
	for i := range g.Entries {
		if g.Entries[i].Name == door {
			entry = &g.Entries[i]
		}
	}
	if g.Format != 2 || entry == nil || !entry.Door || entry.Account == nil || entry.Account.UID != askerUID || entry.Account.Name != "alice" ||
		entry.Request != id || entry.Socket != "alice-api" || entry.KeyMaxTTL != 90*86400 || entry.Route == nil || entry.Route.Path != "/api/v1/call" {
		t.Fatalf("the grant: format %d, entry %+v", g.Format, entry)
	}

	// Proves SPEC §6 ("Proposed for phase M", C-3): once the grant carries the request's identifier blue drops the request, and `portal-blue portals` shows the portal with the request's 8 digits and no pending request.
	rowRE := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(door) + `\s+key\s+socket alice-api\s.*\sunlisted\s+` + id[:8] + `$`)
	var pout string
	testutil.Eventually(t, 60*time.Second, "portals to show the portal and no request", func() bool {
		var code int
		code, pout, _ = portalBlue(askerUID, "portals")
		return code == 0 && rowRE.MatchString(pout) && !strings.Contains(pout, "\nrequests\n")
	})
	// Proves SPEC §6 ("Proposed for phase M"): another account is not shown the unlisted portal nor its request.
	if code, bout, _ := portalBlue(bystanderUID, "portals"); code != 0 || strings.Contains(bout, door) || strings.Contains(bout, id[:8]) {
		t.Fatalf("portals as another account: exit %d, %q", code, bout)
	}
	// Proves SPEC §6 ("Proposed for phase M"): an approved request leaves the admin's `requests`.
	testutil.Eventually(t, 60*time.Second, "requests to be empty", func() bool {
		code, rout, _ := portalgun("", "requests")
		return code == 0 && rout == ""
	})

	w := &world{t: t}
	browser := w.browser()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer browser.CloseIdleConnections()
	testutil.Eventually(t, 120*time.Second, door+" to be served", func() bool {
		resp, err := browser.Get("https://" + door + "/")
		if err != nil {
			browser.CloseIdleConnections()
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusNotFound
	})

	// Proves SPEC §6 ("Proposed for phase K"): a key with a life over the portal's longest is refused with the fixed text.
	if code, kout, kerr := portalBlue(askerUID, "key", "new", "alice-api", "--ttl", "91d"); code != 1 || kout != "" ||
		!strings.HasSuffix(kerr, "portal-blue: the service refused the options: --ttl at most the longest life the name allows, --payload at most 1024 bytes of printable ASCII not beginning or ending with a space\n") {
		t.Fatalf("key new --ttl 91d: exit %d, %q, %q", code, kout, kerr)
	}
	// Proves SPEC §6 ("Proposed for phase M"): `portal-blue key new <socket name>` prints the whole address; a key made without --ttl lives the longest life approve gave, 90 days.
	made := time.Now()
	code, kout, kerr := portalBlue(askerUID, "key", "new", "alice-api")
	km := regexp.MustCompile(`^https://` + regexp.QuoteMeta(door) + `/([A-Za-z0-9_-]{43})/api/v1/call\n$`).FindStringSubmatch(kout)
	im := regexp.MustCompile(`key ([0-9a-f]{32}), expires (\S+)\n`).FindStringSubmatch(kerr)
	if code != 0 || km == nil || im == nil {
		t.Fatalf("key new: exit %d, %q, %q", code, kout, kerr)
	}
	expires, err := time.Parse(time.RFC3339, im[2])
	if err != nil || expires.Sub(made) < 90*24*time.Hour-time.Minute || expires.Sub(made) > 90*24*time.Hour+time.Minute {
		t.Fatalf("the key expires %q, made %v", im[2], made)
	}
	// Proves SPEC §6 ("Proposed for phase M"): a request to the address reaches the account's service with the key's identifier.
	resp, err := browser.Post(strings.TrimSpace(kout), "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "service on a socket" {
		t.Fatalf("the key's address: %d %q", resp.StatusCode, body)
	}
	if got := svc.last(t); got.method != "POST" || got.path != "/api/v1/call" || got.header.Get("X-Portalgun-Key") != im[1] || string(got.body) != "hello" {
		t.Fatalf("the service heard %+v", got)
	}

	// Proves SPEC §6 ("Proposed for phase M"): another account's `key new` on the portal's socket name gets the same refusal as for a name that does not exist.
	c1, o1, e1 := portalBlue(bystanderUID, "key", "new", "alice-api")
	c2, o2, e2 := portalBlue(bystanderUID, "key", "new", "nothing-here")
	if c1 == 0 || c1 != c2 || o1 != o2 || e1 != e2 {
		t.Fatalf("key new as another account: %d %q %q; for a missing name %d %q %q", c1, o1, e1, c2, o2, e2)
	}
}
