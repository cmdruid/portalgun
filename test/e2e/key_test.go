package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"os"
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

// adminIn is adminSplit with standard input given.
func adminIn(ctx context.Context, env admin.Env, stdin string, args ...string) (int, string, string) {
	var out, errs bytes.Buffer
	e := env
	e.Stdin, e.Stdout, e.Stderr = strings.NewReader(stdin), &out, &errs
	code := admin.Run(ctx, e, args)
	return code, out.String(), errs.String()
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

// Proves SPEC §6 ("Proposed for phase O"): bearer keys on a restricted
// unlisted portal with a route, end to end by commands alone. The admin adds
// a wildcard and a restricted portal; `key generate` and `key add` list keys;
// a key sent as a bearer token reaches the service on the route and nothing
// else, every request without a good key gets the one 401 and the service
// hears nothing of it; revoking one key, and every key, ends them.
func TestKeyEndToEnd(t *testing.T) {
	if os.Getuid() == 0 {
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
	blueState := filepath.Join(tmp, "blue")
	far := &receiver{spool: spool}
	dns := &records{}
	hooks := newRelayHooks(t)
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: keyDNS{dns}, Transport: far, KnownAuthority: knownTestAuthority}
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

	listen := "127.0.0.1:" + strconv.Itoa(tlsPort)
	dnsPort, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := "127.0.0.1:" + strconv.Itoa(dnsPort)
	httpAddr := hooks.httpAddr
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
		redcmd.RunOptions(ctx, hooks.redOptions(), []string{"run", "--state", redState, "--spool", spool, "--listen", listen,
			"--listen-http", httpAddr, "--listen-dns", dnsAddr},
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

	// The wildcard, with its records published as the operator does.
	out = must(0, "machine", "wildcard", "private", "--label", "keys")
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

	// Proves SPEC §6 ("Proposed for phase O"): a portal made by `open` with no --name is unlisted and restricted, with a route, and its name is printed on a line of its own.
	out = must(0, "open", "private", strconv.Itoa(svcPort), "--route", "GET,POST:/api/v1/call", "--max-body", "1024")
	unlistedRE := regexp.MustCompile(`(?m)^([a-z2-7]{26}\.keys\.example\.test)$`)
	dm := unlistedRE.FindStringSubmatch(out)
	if dm == nil {
		t.Fatalf("open with no --name printed no unlisted name on a line of its own:\n%s", out)
	}
	unlisted := dm[1]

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
	bearer := func(token string) http.Header { return http.Header{"Authorization": {"Bearer " + token}} }
	call := "https://" + unlisted + "/api/v1/call"
	// A restricted portal answers a request with no credential 401: that is
	// how it shows it is served.
	var fixed401 string
	testutil.Eventually(t, 120*time.Second, unlisted+" to be served", func() bool {
		req, _ := http.NewRequest("GET", call, nil)
		resp, err := browser.Do(req)
		if err != nil {
			browser.CloseIdleConnections()
			return false
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fixed401 = string(b)
		return resp.StatusCode == http.StatusUnauthorized
	})
	// refused401 is the whole of blue's refusal: the status, the challenge,
	// the marker and the page; the service heard nothing.
	refused401 := func(what string, resp *http.Response, body string, heardBefore int) {
		t.Helper()
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Bearer" ||
			len(resp.Header.Values("WWW-Authenticate")) != 1 || resp.Header.Get("X-Portalgun-Answer") != "session-required" || body != fixed401 {
			t.Errorf("%s: %d, WWW-Authenticate %q, answer %q, body %q (want the 401 %q)", what, resp.StatusCode,
				resp.Header.Values("WWW-Authenticate"), resp.Header.Get("X-Portalgun-Answer"), body, fixed401)
		}
		if svc.count() != heardBefore {
			t.Errorf("%s: the service heard it", what)
		}
	}
	// Proves SPEC §6 ("Proposed for phase O"): a request with no credential on a restricted portal gets 401 with `WWW-Authenticate: Bearer`, and the service hears nothing.
	{
		before := svc.count()
		resp, body := get("GET", call, nil, "")
		refused401("no credential", resp, body, before)
	}
	// servedWith waits until blue serves a token on the route.
	servedWith := func(what, token string) {
		t.Helper()
		testutil.Eventually(t, 60*time.Second, "blue to serve "+what, func() bool {
			resp, _ := get("GET", call, bearer(token), "")
			return resp.StatusCode == http.StatusOK
		})
	}

	tokenRE := regexp.MustCompile(`^([A-Za-z0-9_-]{43})\n$`)
	idLineRE := regexp.MustCompile(`(?m)^key ([0-9a-f]{32}) of \S+ expires (\S+)$`)
	// Proves SPEC §6 ("Proposed for phase O"): `key generate` prints the token alone on standard output and the identifier, expiry and warnings on standard error.
	generate := func(args ...string) (token, id, expires string) {
		t.Helper()
		code, kout, kerr := adminSplit(ctx, env, append([]string{"key", "generate", unlisted}, args...)...)
		tm, im := tokenRE.FindStringSubmatch(kout), idLineRE.FindStringSubmatch(kerr)
		if code != 0 || tm == nil || im == nil || !strings.Contains(kerr, "Authorization: Bearer") || strings.Contains(kerr, tm[1]) {
			t.Fatalf("key generate: exit %d, stdout %q, stderr %q", code, kout, kerr)
		}
		servedWith("the generated key", tm[1])
		return tm[1], im[1], im[2]
	}
	genKey, genID, genExpires := generate()
	// Proves SPEC §6 ("Proposed for phase O"): a generated key expires 90 days after the command by default.
	if exp, err := time.Parse(time.RFC3339, genExpires); err != nil || exp.Sub(time.Now().Add(90*24*time.Hour)).Abs() > 10*time.Minute {
		t.Fatalf("the generated key's expiry is %q, want 90 days from now (%v)", genExpires, err)
	}

	// Proves SPEC §6 ("Proposed for phase O"): `key add` reads a key from a 0600 file and prints the identifier alone on standard output, saying on standard error that a key must be random; the key is never in its output.
	appKey := func() string {
		b := make([]byte, 33)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return "app-" + base64.RawURLEncoding.EncodeToString(b)
	}
	idOnlyRE := regexp.MustCompile(`^([0-9a-f]{32})\n$`)
	keyFile := filepath.Join(tmp, "app.key")
	fileKey := appKey()
	if err := os.WriteFile(keyFile, []byte(fileKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, aout, aerr := adminSplit(ctx, env, "key", "add", unlisted, "--file", keyFile)
	fm := idOnlyRE.FindStringSubmatch(aout)
	if code != 0 || fm == nil || !strings.Contains(aerr, "must be random") || strings.Contains(aout+aerr, fileKey) {
		t.Fatalf("key add --file: exit %d, stdout %q, stderr %q", code, aout, aerr)
	}
	fileID := fm[1]
	servedWith("the key added from a file", fileKey)
	// Proves SPEC §6 ("Proposed for phase O"): `key add` reads a key from standard input when it is not a terminal and prints the identifier alone.
	stdinKey := appKey()
	code, aout, aerr = adminIn(ctx, env, stdinKey+"\n", "key", "add", unlisted)
	sm := idOnlyRE.FindStringSubmatch(aout)
	if code != 0 || sm == nil || strings.Contains(aout+aerr, stdinKey) {
		t.Fatalf("key add from standard input: exit %d, stdout %q, stderr %q", code, aout, aerr)
	}
	stdinID := sm[1]
	servedWith("the key added from standard input", stdinKey)
	// Proves SPEC §6 ("Proposed for phase O"): a key already listed on the machine cannot be added again, and the refusal names its identifier and never the key.
	if code, dout, derr := adminIn(ctx, env, fileKey+"\n", "key", "add", unlisted); code == 0 || dout != "" ||
		!strings.Contains(derr, "listed already, as key "+fileID) || strings.Contains(derr, fileKey) {
		t.Fatalf("a key added twice: exit %d, stdout %q, stderr %q", code, dout, derr)
	}

	// Proves SPEC §6 ("Proposed for phase O"): `key list` shows each key by its identifier, its expiry and `generated` or `added`, and never its text.
	code, lout, lerr := adminSplit(ctx, env, "key", "list", unlisted)
	listed := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(lout), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			listed[f[0]] = f[len(f)-1]
		}
	}
	if code != 0 || strings.Count(lout, "\n") != 3 || listed[genID] != "generated" || listed[fileID] != "added" || listed[stdinID] != "added" ||
		!strings.Contains(lout, fileID+" made ") || !strings.Contains(lout, "expires never added") {
		t.Fatalf("key list: exit %d, %q, %q", code, lout, lerr)
	}
	for _, k := range []string{genKey, fileKey, stdinKey} {
		if strings.Contains(lout+lerr, k) {
			t.Fatalf("key list shows a key: %q %q", lout, lerr)
		}
	}

	// Proves SPEC §6 ("Proposed for phase O"): a request with a generated key as a bearer token reaches the service with the route's path and the query, X-Portalgun-Key set to the identifier (a forged one replaced) and no Authorization; no payload header; the key never reaches the service.
	before := svc.count()
	resp, body := get("GET", call+"?x=1", http.Header{"Authorization": {"Bearer " + genKey}, "X-Portalgun-Key": {"forged"},
		"X-Portalgun-Payload": {"forged"}}, "")
	if resp.StatusCode != http.StatusOK || body != "service on a socket" {
		t.Fatalf("with the generated key: %d %q", resp.StatusCode, body)
	}
	got := svc.last(t)
	if svc.count() != before+1 || got.method != "GET" || got.path != "/api/v1/call" || got.query != "x=1" ||
		got.header.Get("X-Portalgun-Key") != genID || len(got.header.Values("X-Portalgun-Key")) != 1 ||
		len(got.header.Values("Authorization")) != 0 || len(got.header.Values("X-Portalgun-Payload")) != 0 {
		t.Fatalf("the service heard %+v", got)
	}
	heardText := got.uri + got.host + string(got.body)
	for k, v := range got.header {
		heardText += k + strings.Join(v, ",")
	}
	if strings.Contains(heardText, genKey) || strings.Contains(heardText, "forged") {
		t.Fatalf("the service heard the key or a forged header: %+v", got)
	}
	// Proves SPEC §6 ("Proposed for phase O"): a request with a key added by `key add` reaches the service with `Authorization` unchanged and X-Portalgun-Key set to its identifier.
	for _, c := range []struct{ key, id string }{{fileKey, fileID}, {stdinKey, stdinID}} {
		before = svc.count()
		resp, body = get("GET", call, http.Header{"Authorization": {"BeArEr  " + c.key}}, "")
		got = svc.last(t)
		if resp.StatusCode != http.StatusOK || svc.count() != before+1 || got.header.Get("Authorization") != "BeArEr  "+c.key ||
			got.header.Get("X-Portalgun-Key") != c.id || len(got.header.Values("X-Portalgun-Payload")) != 0 {
			t.Fatalf("with an added key: %d %q, the service heard %+v", resp.StatusCode, body, got)
		}
	}
	// A POST with a body, with a bearer token.
	before = svc.count()
	resp, _ = get("POST", call, http.Header{"Content-Type": {"text/plain"}, "Authorization": {"Bearer " + genKey}}, "0123456789")
	if got = svc.last(t); resp.StatusCode != http.StatusOK || svc.count() != before+1 || got.method != "POST" || string(got.body) != "0123456789" {
		t.Fatalf("a POST with a body: %d, heard %+v", resp.StatusCode, got)
	}

	// raw sends bytes as they are on a TLS connection of its own and reads the answer.
	raw := func(request string) (*http.Response, string) {
		t.Helper()
		c, err := w.dialTLS(unlisted)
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
		return method + " " + target + " HTTP/1.1\r\nHost: " + unlisted + "\r\nConnection: close\r\n" + strings.Join(extra, "") + "\r\n"
	}
	auth := "Authorization: Bearer " + genKey + "\r\n"
	wrongToken := strings.Repeat("A", 43)

	// Proves SPEC §6 ("Proposed for phase O"): a request with a wrong token, a token with something after it, no token after the scheme, a token of the wrong length, `Basic`, two Authorization lines, a tab for the space, or the old form of the key in the path gets the 401 with `WWW-Authenticate: Bearer` and the service hears nothing; a POST with a wrong token gets 401, not 403.
	credentialRefusals := []struct {
		what   string
		method string
		target string
		header http.Header
		body   string
	}{
		{"a wrong token", "GET", call, bearer(wrongToken), ""},
		{"a wrong token on a POST", "POST", call, http.Header{"Authorization": {"Bearer " + wrongToken}, "Content-Type": {"text/plain"}}, "abc"},
		{"a token and something after it", "GET", call, http.Header{"Authorization": {"Bearer " + genKey + " x"}}, ""},
		{"a scheme and no token", "GET", call, http.Header{"Authorization": {"Bearer"}}, ""},
		{"a token too short", "GET", call, bearer("short"), ""},
		{"Basic", "GET", call, http.Header{"Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte("user:"+genKey))}}, ""},
		{"a token with no scheme", "GET", call, http.Header{"Authorization": {genKey}}, ""},
		{"two Authorization lines", "GET", call, http.Header{"Authorization": {"Bearer " + genKey, "Bearer " + genKey}}, ""},
		{"a tab for the space", "GET", call, http.Header{"Authorization": {"Bearer\t" + genKey}}, ""},
		{"the old form, a generated key in the path", "GET", "https://" + unlisted + "/" + genKey + "/api/v1/call", nil, ""},
		{"the old form, an added key in the path", "GET", "https://" + unlisted + "/" + fileKey + "/api/v1/call", nil, ""},
	}
	for _, c := range credentialRefusals {
		before = svc.count()
		resp, body := get(c.method, c.target, c.header, c.body)
		refused401(c.what, resp, body, before)
	}
	// Proves SPEC §6 ("Proposed for phase O"): without a credential every path and method on a restricted portal with a route gets the same 401: the route is not probed.
	for _, c := range []struct{ method, path string }{{"GET", "/"}, {"GET", "/api/v1/other"}, {"DELETE", "/api/v1/call"}, {"POST", "/other"}} {
		before = svc.count()
		resp, body := get(c.method, "https://"+unlisted+c.path, nil, "")
		refused401(c.method+" "+c.path+" with no credential", resp, body, before)
	}

	// Proves SPEC §6 ("Proposed for phase O"): with a good key the route still binds: off its path, with another method, with an escaped letter, over its largest body, with an undeclared length or with an upgrade the request is refused after the credential, and the service hears nothing.
	routeRefusals := []struct {
		what   string
		status int
		do     func() (*http.Response, string)
	}{
		{"another path", 404, func() (*http.Response, string) {
			return get("GET", "https://"+unlisted+"/api/v1/other", bearer(genKey), "")
		}},
		{"a method the route does not allow", 404, func() (*http.Response, string) { return get("DELETE", call, bearer(genKey), "") }},
		{"an escaped letter in the path", 404, func() (*http.Response, string) { return raw(rawReq("GET", "/api/v1/c%61ll", auth)) }},
		{"a body over the largest", 413, func() (*http.Response, string) {
			return raw(rawReq("POST", "/api/v1/call", auth, "Content-Length: 2000\r\n"))
		}},
		{"a chunked body", 411, func() (*http.Response, string) {
			return raw(rawReq("POST", "/api/v1/call", auth, "Transfer-Encoding: chunked\r\n") + "0\r\n\r\n")
		}},
		{"an upgrade", 404, func() (*http.Response, string) {
			return raw(rawReq("GET", "/api/v1/call", auth, "Upgrade: websocket\r\n", "Connection: Upgrade\r\n"))
		}},
	}
	for _, r := range routeRefusals {
		before = svc.count()
		resp, body := r.do()
		if resp.StatusCode != r.status {
			t.Errorf("%s: status %d, want %d (%q)", r.what, resp.StatusCode, r.status, body)
		}
		if svc.count() != before {
			t.Errorf("%s: the service heard it", r.what)
		}
	}

	// Proves SPEC §6 ("Proposed for phase N"): what the machine serves is read with `portalgun status`: the unlisted portal and its port.
	testutil.Eventually(t, 60*time.Second, "status to show the unlisted portal and its port", func() bool {
		return strings.Contains(must(0, "status"), "serves "+unlisted+": restricted, port "+strconv.Itoa(svcPort))
	})

	// Proves SPEC §6 ("Proposed for phase O"): port 80 answers a request that carries an Authorization header 403 with no Location, whatever the name, and redirects one that does not.
	{
		plain := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, _ := http.NewRequest("GET", "http://"+httpAddr+"/api/v1/call", nil)
		req.Host = unlisted
		req.Header.Set("Authorization", "Bearer "+genKey)
		resp, err := plain.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Location") != "" {
			t.Fatalf("port 80 with Authorization: %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
		}
		req, _ = http.NewRequest("GET", "http://"+httpAddr+"/api/v1/call", nil)
		req.Host = unlisted
		resp, err = plain.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode < 300 || resp.StatusCode > 399 || !strings.HasPrefix(resp.Header.Get("Location"), "https://"+unlisted) {
			t.Fatalf("port 80 without Authorization: %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// Proves SPEC §6 ("Proposed for phase O"): `key revoke <portal> <id>` ends that key: once blue has the grant the key gets the 401 and the service hears nothing, and the portal's other keys are served.
	if code, rout, rerr := adminSplit(ctx, env, "key", "revoke", unlisted, genID); code != 0 || !strings.Contains(rout, "key "+genID+" of "+unlisted+" ends when the machine receives the grant") {
		t.Fatalf("key revoke: exit %d, %q, %q", code, rout, rerr)
	}
	// A still-valid key is served until the grant arrives: the count is
	// taken once the key is refused.
	testutil.Eventually(t, 60*time.Second, "blue to end the revoked key", func() bool {
		resp, _ := get("GET", call, bearer(genKey), "")
		return resp.StatusCode == http.StatusUnauthorized
	})
	before = svc.count()
	resp, body = get("GET", call, bearer(genKey), "")
	refused401("the revoked key", resp, body, before)
	if resp, _ := get("GET", call, bearer(fileKey), ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("another key after one was revoked: %d", resp.StatusCode)
	}

	// Proves SPEC §6 ("Proposed for phase O"): a key with a life of its own (`--ttl`) is served while it lives and refused once it has ended, with the 401 and the service hearing nothing; its expiry is the command's time plus the life.
	{
		start := time.Now()
		code, kout, kerr := adminSplit(ctx, env, "key", "generate", unlisted, "--ttl", "8s")
		tm, im := tokenRE.FindStringSubmatch(kout), idLineRE.FindStringSubmatch(kerr)
		if code != 0 || tm == nil || im == nil {
			t.Fatalf("key generate --ttl 8s: exit %d, stdout %q, stderr %q", code, kout, kerr)
		}
		if exp, err := time.Parse(time.RFC3339, im[2]); err != nil || exp.Sub(start.Add(8*time.Second)).Abs() > 5*time.Second {
			t.Fatalf("the expiry of a key of 8 seconds is %q (%v)", im[2], err)
		}
		served := false
		testutil.Eventually(t, 60*time.Second, "the key of 8 seconds to end", func() bool {
			resp, _ := get("GET", call, bearer(tm[1]), "")
			switch resp.StatusCode {
			case http.StatusOK:
				served = true
			case http.StatusUnauthorized:
				return served
			}
			return false
		})
		if !served {
			t.Fatal("the key of 8 seconds was never served before it ended")
		}
		before = svc.count()
		resp, body = get("GET", call, bearer(tm[1]), "")
		refused401("an expired key", resp, body, before)
	}

	// Proves SPEC §6 ("Proposed for phase O"): `portalgun revoke --keys` on the admin, pushed, ends every key of the portal, and `key list` is then empty.
	must(0, "revoke", unlisted, "--keys")
	for _, k := range []string{fileKey, stdinKey} {
		testutil.Eventually(t, 60*time.Second, "blue to end a key by the new grant", func() bool {
			resp, _ := get("GET", call, bearer(k), "")
			return resp.StatusCode == http.StatusUnauthorized
		})
		before = svc.count()
		resp, body = get("GET", call, bearer(k), "")
		refused401("an ended key", resp, body, before)
	}
	if code, lout, lerr := adminSplit(ctx, env, "key", "list", unlisted); code != 0 || strings.TrimSpace(lout) != "" {
		t.Fatalf("key list after revoke --keys: exit %d, %q, %q", code, lout, lerr)
	}
	// Proves AGENTS.md rule 2: blue's log holds no key.
	if l := blueLog.String(); strings.Contains(l, genKey) || strings.Contains(l, fileKey) || strings.Contains(l, stdinKey) {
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
	out = must(0, "open", "private", sockPath, "--route", "GET:/api/v1/call")
	skm := unlistedRE.FindStringSubmatch(out)
	if skm == nil {
		t.Fatalf("open printed no unlisted name:\n%s", out)
	}
	sunlisted := skm[1]
	testutil.Eventually(t, 60*time.Second, sunlisted+" to be served", func() bool {
		resp, err := browser.Get("https://" + sunlisted + "/")
		if err != nil {
			browser.CloseIdleConnections()
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusUnauthorized
	})
	code, kout, kerr := adminSplit(ctx, env, "key", "generate", sunlisted)
	km := tokenRE.FindStringSubmatch(kout)
	if code != 0 || km == nil {
		t.Fatalf("key generate: exit %d, %q, %q", code, kout, kerr)
	}
	sockCall := "https://" + sunlisted + "/api/v1/call"
	testutil.Eventually(t, 60*time.Second, "blue to refuse the socket of its own account", func() bool {
		resp, _ := get("GET", sockCall, bearer(km[1]), "")
		return resp.StatusCode == http.StatusBadGateway
	})
	for range 2 {
		if resp, body := get("GET", sockCall, bearer(km[1]), ""); resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("a socket of blue's own: %d %q", resp.StatusCode, body)
		}
	}
	if sockSvc.count() != 0 {
		t.Fatal("blue connected to a socket of its own account")
	}
	want := "machine private: serves " + sunlisted + ": restricted, socket " + sockPath + ", path owned by portal-blue, last connection owned by portal-blue"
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
