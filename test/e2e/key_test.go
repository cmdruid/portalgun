package e2e

import (
	"bufio"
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
	"github.com/cmdruid/portalgun/internal/hello"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// keyDNS is the test resolver that also answers for a wildcard's challenge
// name: delegated to the tunnel name, as the operator's records do.
type keyDNS struct{ *records }

func (keyDNS) ChallengeNameServers(context.Context, names.Name) ([]names.Name, error) {
	n, err := names.Parse("tunnel.example.test")
	return []names.Name{n}, err
}

// keyHeard is one request the service on the socket received.
type keyHeard struct {
	method, uri, path, query, host string
	header                         http.Header
	body                           []byte
}

// keyService records every request it receives, on a socket.
type keyService struct {
	mu    sync.Mutex
	heard []keyHeard
}

func (s *keyService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	s.heard = append(s.heard, keyHeard{method: r.Method, uri: r.RequestURI, path: r.URL.Path, query: r.URL.RawQuery,
		host: r.Host, header: r.Header.Clone(), body: body})
	s.mu.Unlock()
	_, _ = io.WriteString(w, "service on a socket")
}

func (s *keyService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.heard)
}

func (s *keyService) last(t *testing.T) keyHeard {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.heard) == 0 {
		t.Fatal("the service heard nothing")
	}
	return s.heard[len(s.heard)-1]
}

// adminSplit runs the admin once with its standard output and standard error
// apart, and returns the exit code and the two.
func adminSplit(ctx context.Context, env admin.Env, args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	e := env
	e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &out, &errs
	code := admin.Run(ctx, e, args)
	return code, out.String(), errs.String()
}

// Proves SPEC §6 ("Proposed for phase K"): a name of mode key on a Unix
// socket, end to end, by commands alone. The admin adds a wildcard and a
// unlisted portal with a route; the admin makes a key; the key opens the route
// to the service on the socket and nothing else, every other request gets
// the one fixed refusal and the service hears nothing of it; revoking one
// key, and every key, ends them.
func TestKeyEndToEnd(t *testing.T) {
	me := os.Getuid()
	if me == 0 {
		t.Skip("the socket's owner must not be root")
	}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	// The service, on a port of its own: one account runs everything here,
	// so a socket of this test's could only be blue's own, which blue
	// refuses (proved below); a service that answers is on a port.
	svc := &keyService{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svcPort := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: svc}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close() })

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState, socket := filepath.Join(tmp, "blue"), filepath.Join(tmp, "run", "control.sock")
	if err := os.Mkdir(filepath.Join(tmp, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	far := &receiver{spool: spool}
	dns := &records{}
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: keyDNS{dns}, Transport: far}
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
	opts := bluecmd.Options{
		Caller: func(c *net.UnixConn) (control.Caller, bool) {
			if v := playing.Load(); v >= 0 {
				return control.Caller{UID: uint32(v)}, true
			}
			return control.PeerCaller(c)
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
	httpPort, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	httpAddr := "127.0.0.1:" + strconv.Itoa(httpPort)
	t.Cleanup(resolver.ForwardTXT("_acme-challenge.keys.example.test", dnsAddr))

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
		redcmd.Run(ctx, []string{"run", "--state", redState, "--spool", spool, "--listen", listen,
			"--listen-http", httpAddr, "--listen-dns", dnsAddr},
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

	// The wildcard, with its records published as the operator does.
	out = must(0, "machine", "wildcard", "private", "--label", "keys", "--account", "svc:"+strconv.Itoa(me))
	const caaPrefix = "keys.example.test. CAA 0 issue "
	caa := ""
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), caaPrefix); ok {
			caa = strings.Trim(v, `"`)
		}
	}
	if caa == "" {
		t.Fatalf("open printed no CAA record for the wildcard:\n%s", out)
	}
	dns.publish("keys.example.test", caa)
	must(0, "verify", "*.keys.example.test")

	// Proves SPEC §6 ("Proposed for phase K"): an unlisted portal is made by `open` with no --name, the admin makes its label and prints its name on a line of its own.
	out = must(0, "open", "--on", "private", "--to", "port:"+strconv.Itoa(svcPort), "--access", "key",
		"--route", "GET,POST:/api/v1/call", "--max-body", "1024")
	doorRE := regexp.MustCompile(`(?m)^([a-z2-7]{26}\.keys\.example\.test)$`)
	dm := doorRE.FindStringSubmatch(out)
	if dm == nil {
		t.Fatalf("open with no --name printed no unlisted name on a line of its own:\n%s", out)
	}
	door := dm[1]

	w := &world{t: t}
	browser := w.browser()
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer browser.CloseIdleConnections()
	get := func(method, target string, header http.Header, body string) (*http.Response, string) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, target, rd)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range header {
			req.Header[k] = v
		}
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, req.URL.Host, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	// A key name answers the fixed 404 to a request without a key: that is
	// how it shows it is served.
	var fixed404 string
	testutil.Eventually(t, 120*time.Second, door+" to be served", func() bool {
		req, _ := http.NewRequest("GET", "https://"+door+"/", nil)
		resp, err := browser.Do(req)
		if err != nil {
			browser.CloseIdleConnections()
			return false
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fixed404 = string(b)
		return resp.StatusCode == http.StatusNotFound
	})

	// Proves SPEC §6 ("Proposed for phase K"): the admin makes a key with `key new`: the whole address, key included, is the one line on standard output, its identifier on standard error.
	keyRE := regexp.MustCompile(`^https://[^/]+/([A-Za-z0-9_-]{43})/api/v1/call\n$`)
	idRE := regexp.MustCompile(`key ([0-9a-f]{32}) of `)
	newKey := func(payload string) (key, id string) {
		t.Helper()
		code, kout, kerr := adminSplit(ctx, env, "key", "new", door, "--payload", payload)
		km, im := keyRE.FindStringSubmatch(kout), idRE.FindStringSubmatch(kerr)
		if code != 0 || km == nil || im == nil {
			t.Fatalf("key new: exit %d, stdout %q, stderr %q", code, kout, kerr)
		}
		// The gateway holds the grant; blue receives it a little later.
		testutil.Eventually(t, 60*time.Second, "blue to serve the new key", func() bool {
			resp, _ := get("GET", "https://"+door+"/"+km[1]+"/api/v1/call", nil, "")
			return resp.StatusCode == http.StatusOK
		})
		return km[1], im[1]
	}
	key, keyID := newKey("tenant-7")
	// Proves SPEC §6 ("Proposed for phase K"): `key list` shows the key by its identifier and never its text.
	code, lout, lerr := adminSplit(ctx, env, "key", "list", door)
	if code != 0 || strings.Count(lout, "\n") != 1 || !strings.Contains(lout, keyID) || strings.Contains(lout, key) || strings.Contains(lerr, key) {
		t.Fatalf("key list: exit %d, %q, %q", code, lout, lerr)
	}

	// Proves SPEC §6 ("Proposed for phase K"): with the key the request reaches the service with the route's path and the query, blue's two headers and no forged one, no Referer, and the answer carries Referrer-Policy: no-referrer; the service never receives the key.
	before := svc.count()
	resp, body := get("GET", "https://"+door+"/"+key+"/api/v1/call?x=1", http.Header{
		"Referer": {"https://elsewhere.example.test/" + key + "/"}, "X-Portalgun-Key": {"forged"}}, "")
	if resp.StatusCode != http.StatusOK || body != "service on a socket" {
		t.Fatalf("with the key: %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("Referrer-Policy is %q", resp.Header.Get("Referrer-Policy"))
	}
	got := svc.last(t)
	if svc.count() != before+1 || got.method != "GET" || got.path != "/api/v1/call" || got.query != "x=1" ||
		got.header.Get("X-Portalgun-Key") != keyID || len(got.header.Values("X-Portalgun-Key")) != 1 ||
		got.header.Get("X-Portalgun-Payload") != "tenant-7" || got.header.Get("Referer") != "" {
		t.Fatalf("the service heard %+v", got)
	}
	heardText := got.uri + got.host + string(got.body)
	for k, v := range got.header {
		heardText += k + strings.Join(v, ",")
	}
	if strings.Contains(heardText, key) || strings.Contains(heardText, "forged") {
		t.Fatalf("the service heard the key or a forged header: %+v", got)
	}
	// A POST with a body.
	before = svc.count()
	resp, _ = get("POST", "https://"+door+"/"+key+"/api/v1/call", http.Header{"Content-Type": {"text/plain"}}, "0123456789")
	if got = svc.last(t); resp.StatusCode != http.StatusOK || svc.count() != before+1 || got.method != "POST" || string(got.body) != "0123456789" {
		t.Fatalf("a POST with a body: %d, heard %+v", resp.StatusCode, got)
	}

	// raw sends bytes as they are on a TLS connection of its own and reads the answer.
	raw := func(request string) (*http.Response, string) {
		t.Helper()
		c, err := w.dialTLS(door)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.WriteString(c, request); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("reading the answer: %v", err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}
	rawReq := func(method, target string, extra ...string) string {
		return method + " " + target + " HTTP/1.1\r\nHost: " + door + "\r\nConnection: close\r\n" + strings.Join(extra, "") + "\r\n"
	}
	wrongKey := strings.Repeat("A", 43)
	refusals := []struct {
		what   string
		status int
		do     func() (*http.Response, string)
	}{
		// Proves SPEC §6 ("Proposed for phase K"): [K-33] a request with no key gets the one fixed refusal.
		{"no key", 404, func() (*http.Response, string) { return get("GET", "https://"+door+"/api/v1/call", nil, "") }},
		// Proves SPEC §6 ("Proposed for phase K"): [K-26, K-33] a wrong key of the right form gets the fixed refusal.
		{"a wrong key", 404, func() (*http.Response, string) {
			return get("GET", "https://"+door+"/"+wrongKey+"/api/v1/call", nil, "")
		}},
		// Proves SPEC §6 ("Proposed for phase K"): [K-35] a route forwards nothing but its one path.
		{"another path", 404, func() (*http.Response, string) {
			return get("GET", "https://"+door+"/"+key+"/api/v1/other", nil, "")
		}},
		// Proves SPEC §6 ("Proposed for phase K"): [K-35] a route forwards nothing but the methods it allows.
		{"a method the route does not allow", 404, func() (*http.Response, string) {
			return get("DELETE", "https://"+door+"/"+key+"/api/v1/call", nil, "")
		}},
		// Proves SPEC §6 ("Proposed for phase K"): [K-36] a path not in plainest form (an escaped letter) is refused, and compared as the client sent it.
		{"an escaped letter in the path", 404, func() (*http.Response, string) { return raw(rawReq("GET", "/"+key+"/api/v1/c%61ll")) }},
		// Proves SPEC §6 ("Proposed for phase K"): [K-27] a declared length over the route's largest is refused with 413 before a byte is read.
		{"a body over the largest", 413, func() (*http.Response, string) {
			return raw(rawReq("POST", "/"+key+"/api/v1/call", "Content-Length: 2000\r\n"))
		}},
		// Proves SPEC §6 ("Proposed for phase K"): [K-27] a body whose length is not declared is refused with 411.
		{"a chunked body", 411, func() (*http.Response, string) {
			return raw(rawReq("POST", "/"+key+"/api/v1/call", "Transfer-Encoding: chunked\r\n") + "0\r\n\r\n")
		}},
		// Proves SPEC §6 ("Proposed for phase K"): [K-37] an upgrade on a key's request is refused unless the route allows it.
		{"an upgrade", 404, func() (*http.Response, string) {
			return raw(rawReq("GET", "/"+key+"/api/v1/call", "Upgrade: websocket\r\n", "Connection: Upgrade\r\n"))
		}},
	}
	for _, r := range refusals {
		before = svc.count()
		resp, body := r.do()
		if resp.StatusCode != r.status {
			t.Errorf("%s: status %d, want %d (%q)", r.what, resp.StatusCode, r.status, body)
		}
		if r.status == 404 && body != fixed404 {
			t.Errorf("%s: the refusal's text %q differs from the fixed %q", r.what, body, fixed404)
		}
		if svc.count() != before {
			t.Errorf("%s: the service heard it", r.what)
		}
	}

	// Proves SPEC §6 ("Proposed for phase K"): `portal-blue portals` shows the unlisted portal to its account with its destination and access.
	code, nout, nerr := portalBlue(int64(me), "portals", "--control", socket)
	if code != 0 || !regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(door)+`\s+key\s+`+strconv.Itoa(svcPort)+`\s.*\sunlisted$`).MatchString(nout) {
		t.Fatalf("portal-blue portals as the name's account: exit %d, %q, %q", code, nout, nerr)
	}
	// Proves SPEC §6 ("Proposed for phase K"): unlisted portals are left out of the list for other accounts.
	if code, nout, _ = portalBlue(bystanderUID, "portals", "--control", socket); code != 0 || strings.Contains(nout, door) {
		t.Fatalf("portal-blue portals as another account: exit %d, %q", code, nout)
	}

	// Proves SPEC §6 ("Proposed for phase K"): port 80 answers a key's address with 403 and no Location: the key is never redirected, never sent in clear.
	{
		req, _ := http.NewRequest("GET", "http://"+httpAddr+"/"+key+"/api/v1/call", nil)
		req.Host = door
		resp, err := (&http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Location") != "" {
			t.Fatalf("port 80: %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// Proves SPEC §6 ("Proposed for phase K"): `key revoke <portal> <id>` ends that key at once.
	if code, rout, rerr := adminSplit(ctx, env, "key", "revoke", door, keyID); code != 0 || !strings.Contains(rout, "key "+keyID+" of "+door+" ends when the machine receives the grant") {
		t.Fatalf("key revoke: exit %d, %q, %q", code, rout, rerr)
	}
	testutil.Eventually(t, 60*time.Second, "blue to end the revoked key", func() bool {
		resp, _ := get("GET", "https://"+door+"/"+key+"/api/v1/call", nil, "")
		return resp.StatusCode == http.StatusNotFound
	})

	// Proves SPEC §6 ("Proposed for phase K"): [K-22] `portalgun revoke --keys` on the admin, pushed, ends every key of the name.
	key2, _ := newKey("second")
	if resp, _ := get("GET", "https://"+door+"/"+key2+"/api/v1/call", nil, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("the second key: %d", resp.StatusCode)
	}
	must(0, "revoke", door, "--keys")
	before = svc.count()
	testutil.Eventually(t, 60*time.Second, "blue to end the second key by the new grant", func() bool {
		resp, _ := get("GET", "https://"+door+"/"+key2+"/api/v1/call", nil, "")
		return resp.StatusCode == http.StatusNotFound
	})
	if svc.count() != before {
		t.Fatal("the service heard a request with an ended key")
	}
	if code, lout, lerr := adminSplit(ctx, env, "key", "list", door); code != 0 || strings.TrimSpace(lout) != "" {
		t.Fatalf("key list after revoke --all: exit %d, %q, %q", code, lout, lerr)
	}
	// Proves AGENTS.md rule 2: blue's log holds neither key.
	if l := blueLog.String(); strings.Contains(l, key) || strings.Contains(l, key2) {
		t.Fatal("blue's log holds a key")
	}

	// Proves SPEC §6 ("Proposed for phase N"): a portal on a socket owned by blue's own account (one account runs everything here) is refused at every request with blue's 502, the service never reached, and `status` says "owned by portal-blue" for its path and its last connection.
	sockDir := filepath.Join(tmp, "svc")
	if err := os.Mkdir(sockDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "s.sock")
	sockSvc := &keyService{}
	sln, err := hello.ListenSocket(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	ssrv := &http.Server{Handler: sockSvc}
	go func() { _ = ssrv.Serve(sln) }()
	t.Cleanup(func() { ssrv.Close() })
	out = must(0, "open", "--on", "private", "--to", "socket:"+sockPath, "--access", "key", "--route", "GET:/api/v1/call")
	sm := doorRE.FindStringSubmatch(out)
	if sm == nil {
		t.Fatalf("open printed no unlisted name:\n%s", out)
	}
	sdoor := sm[1]
	testutil.Eventually(t, 60*time.Second, sdoor+" to be served", func() bool {
		resp, err := browser.Get("https://" + sdoor + "/")
		if err != nil {
			browser.CloseIdleConnections()
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusNotFound
	})
	code, kout, kerr := adminSplit(ctx, env, "key", "new", sdoor)
	km := regexp.MustCompile(`^https://[^/]+/([A-Za-z0-9_-]{43})/api/v1/call\n$`).FindStringSubmatch(kout)
	if code != 0 || km == nil {
		t.Fatalf("key new: exit %d, %q, %q", code, kout, kerr)
	}
	testutil.Eventually(t, 60*time.Second, "blue to refuse the socket of its own account", func() bool {
		resp, _ := get("GET", "https://"+sdoor+"/"+km[1]+"/api/v1/call", nil, "")
		return resp.StatusCode == http.StatusBadGateway
	})
	for range 2 {
		if resp, body := get("GET", "https://"+sdoor+"/"+km[1]+"/api/v1/call", nil, ""); resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("a socket of blue's own: %d %q", resp.StatusCode, body)
		}
	}
	if sockSvc.count() != 0 {
		t.Fatal("blue connected to a socket of its own account")
	}
	want := "machine private: serves " + sdoor + ": socket " + sockPath + ", path owned by portal-blue, last connection owned by portal-blue"
	var status string
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the last status:\n%s", status)
		}
	})
	testutil.Eventually(t, 60*time.Second, "status to say the socket is blue's own", func() bool {
		status = must(0, "status")
		return strings.Contains(status, want)
	})
	if strings.Contains(blueLog.String(), sockPath) {
		t.Fatal("blue's log repeats the socket's path")
	}
}
