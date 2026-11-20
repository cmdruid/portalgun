package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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

// leafThrough requests name through red, whatever certificate it is served,
// and returns the chain it was served and the status.
func leafThrough(name string) ([]*x509.Certificate, int, error) {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, redAddr())
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}}
	resp, err := client.Get("https://" + name + "/")
	if err != nil {
		return nil, 0, err
	}
	resp.Body.Close()
	return resp.TLS.PeerCertificates, resp.StatusCode, nil
}

// chainVerifies reports whether the served chain leads to a root in roots
// and is valid for name.
func chainVerifies(chain []*x509.Certificate, roots *x509.CertPool, name string) bool {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name})
	return err == nil
}

var accountURI = regexp.MustCompile(`accounturi=([^;"]+)`)

// caaValue returns the value of the CAA record printed for name in out, with
// its quotes taken off, and the whole line.
func caaValue(out, name string) (value, line string) {
	prefix := name + ". CAA 0 issue "
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), prefix); ok {
			return strings.Trim(v, `"`), strings.TrimSpace(l)
		}
	}
	return "", ""
}

// Proves SPEC §6 ("The consumer's certificate"): a wildcard whose second account is at another authority is issued by that authority, by commands alone, while a static name keeps the first.
func TestWildcardAuthorityEndToEnd(t *testing.T) {
	const (
		label    = "second"
		wildBase = label + ".example.test"
		static   = "plain.example.test"
	)
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	// Step 1. Two authorities, the three programs, a static name.
	// Proves SPEC §6 ("The consumer's certificate"): the two authorities are distinct, each with its own issuing root.
	bTLS, err := testutil.QuietPort()
	if err != nil {
		t.Fatal(err)
	}
	authB, err := testutil.StartPebble(testutil.PebbleOptions{WorkDir: t.TempDir(), TLSPort: bTLS, DNSAddr: resolver.Addr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { authB.Stop() })
	rootsA, err := authority.IssuerRoots()
	if err != nil {
		t.Fatal(err)
	}
	rootsB, err := authB.IssuerRoots()
	if err != nil {
		t.Fatal(err)
	}
	if rootsA.Equal(rootsB) {
		t.Fatal("the two authorities have one root")
	}

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState := filepath.Join(tmp, "blue")
	dns := &records{}
	hooks := newRelayHooks(t)
	// The second authority, behind a front of its own port, which the
	// relay carries as well (phase P, D-12).
	authBURL, authBPort, err := front.Also(authB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Remove(authBPort) })
	hooks.extra = []uint16{authBPort}
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: keyDNS{dns}, Transport: &receiver{spool: spool}, KnownAuthority: knownTestAuthority}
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
	portalBlue := func(args ...string) (int, string, string) {
		t.Helper()
		var out, errs bytes.Buffer
		code := 0
		// Setup and wildcard-issuer reach the authority from the machine's
		// own address, not through the relay (phase P, D-13).
		hooks.setUp(func() { code = bluecmd.MainContext(ctx, args, strings.NewReader(""), &out, &errs) })
		return code, out.String(), errs.String()
	}
	listen := redAddr()
	dnsPort, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := "127.0.0.1:" + strconv.Itoa(dnsPort)
	t.Cleanup(resolver.ForwardTXT("_acme-challenge."+wildBase, dnsAddr))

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
			"--listen-http", hooks.httpAddr, "--listen-dns", dnsAddr},
			func(string) string { return "" }, strings.NewReader(""), io.Discard, &redLog)
	}()
	must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	invite := strings.TrimSpace(must(0, "gateway", "show", "red1"))
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	rootsFile := filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")
	// The services here are on ports: one account runs everything, so a socket
	// of the test's would be blue's own, which blue refuses (phase P, D-1).
	code, pair, errs := portalBlue("setup", invite, "--agree-tos", "--allow-ports", "--state", blueState,
		"--authority", frontURL(), "--authority-roots", rootsFile)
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

	// The second account is opened before blue runs: the command says to
	// restart the service afterwards.
	code, line, errs := portalBlue("wildcard-issuer", "--authority", authBURL,
		"--authority-roots", rootsFile, "--agree-tos", "--state", blueState)
	if code != 0 || strings.Count(line, "\n") != 1 || !strings.HasPrefix(line, "portalgun-account.") {
		t.Fatalf("wildcard-issuer: exit %d, stdout %q, stderr %q", code, line, errs)
	}
	line = strings.TrimSpace(line)

	running.Add(1)
	go func() {
		defer running.Done()
		bluecmd.MainOptions(ctx, hooks.blueOptions(bluecmd.Options{}), []string{"run", "--state", blueState, "--dial", listen},
			strings.NewReader(""), io.Discard, &blueLog)
	}()

	newService := func(text string) int {
		s := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { io.WriteString(rw, text) }))
		t.Cleanup(s.Close)
		return s.Listener.Addr().(*net.TCPAddr).Port
	}
	staticPort, unlistedPort := newService("static service"), newService("unlisted service")

	// Proves SPEC §6 ("The consumer's certificate"): a static name on a machine that has a second account is added and verified as before, with the first account in its CAA record, and is served.
	out = must(0, "open", "--name", "plain", "private", strconv.Itoa(staticPort), "--open")
	firstCAA, _ := caaValue(out, static)
	firstAccount := accountURI.FindStringSubmatch(firstCAA)
	if firstAccount == nil {
		t.Fatalf("open printed no CAA record naming an account for the static name:\n%s", out)
	}
	dns.publish(static, firstCAA)
	must(0, "verify", static)
	testutil.Eventually(t, 90*time.Second, static+" to be served", func() bool {
		_, status, err := leafThrough(static)
		return err == nil && status == 200
	})

	// Step 2: the second account is recorded before the wildcard is added.
	// Proves SPEC §6 ("The consumer's certificate"): `machine issuer-account` records the line, and the wildcard's CAA record then names the second authority and the second account, not the first.
	// The pairing string and the account line come on standard input (phase P, D-2a).
	{
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(strings.TrimSpace(line)+"\n"), &out, &out
		if code := admin.Run(ctx, e, []string{"machine", "issuer-account", "private"}); code != 0 {
			t.Fatalf("portalgun machine issuer-account: exit %d:\n%s", code, out.String())
		}
	}
	out = must(0, "machine", "wildcard", "private", "--label", label)
	wildCAA, wildLine := caaValue(out, wildBase)
	t.Logf("printed CAA record: %s", wildLine)
	secondAccount := accountURI.FindStringSubmatch(wildCAA)
	if secondAccount == nil || secondAccount[1] == firstAccount[1] {
		t.Fatalf("the wildcard's CAA record %q does not name a second account (first %q)", wildLine, firstAccount[1])
	}
	// Both test authorities answer to one CAA identity, so the account's
	// address, which is on the second authority's own port, tells them apart.
	if bAddr := strings.TrimSuffix(strings.TrimPrefix(authBURL, "https://"), "/dir"); !strings.Contains(secondAccount[1], bAddr) || strings.Contains(firstAccount[1], bAddr) {
		t.Fatalf("the accounts are not at the authorities they should be at: first %q, second %q, B %q", firstAccount[1], secondAccount[1], bAddr)
	}
	dns.publish(wildBase, wildCAA)
	must(0, "verify", "*."+wildBase)

	// Proves SPEC §6 ("The consumer's certificate"): under such a wildcard an unlisted portal is added by command, to a listener of its own, and is served.
	out = must(0, "open", "private", strconv.Itoa(unlistedPort), "--restricted")
	m := regexp.MustCompile(`(?m)^([a-z2-7]{26}\.second\.example\.test)$`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("open with no --name printed no unlisted name:\n%s", out)
	}
	unlisted := m[1]
	var unlistedChain []*x509.Certificate
	testutil.Eventually(t, 120*time.Second, unlisted+" to be served", func() bool {
		chain, status, err := leafThrough(unlisted)
		unlistedChain = chain
		// An unlisted portal cannot be public (L-14), so it has link access,
		// and blue answers a visit without a link with 401: served, by the
		// certificate under test, but not given the service's page.
		return err == nil && status == http.StatusUnauthorized
	})

	// Step 3.
	// Proves SPEC §6 ("The consumer's certificate"): the unlisted portal's certificate comes from the second authority and from no other.
	if !chainVerifies(unlistedChain, rootsB, unlisted) || chainVerifies(unlistedChain, rootsA, unlisted) {
		t.Errorf("the unlisted's certificate: verifies at B %v, at A %v",
			chainVerifies(unlistedChain, rootsB, unlisted), chainVerifies(unlistedChain, rootsA, unlisted))
	}
	// Proves SPEC §6 ("The consumer's certificate"): the static name keeps the first authority.
	staticChain, status, err := leafThrough(static)
	if err != nil || status != 200 {
		t.Fatalf("the static name: %d, %v", status, err)
	}
	if !chainVerifies(staticChain, rootsA, static) || chainVerifies(staticChain, rootsB, static) {
		t.Errorf("the static name's certificate: verifies at A %v, at B %v",
			chainVerifies(staticChain, rootsA, static), chainVerifies(staticChain, rootsB, static))
	}

	// Step 4.
	// Proves SPEC §6 ("The consumer's certificate"): under such a wildcard a typed named portal is refused with the unlisted-only sentence.
	out = must(1, "open", "--name", "typed.second", "private", strconv.Itoa(unlistedPort), "--restricted")
	if !strings.Contains(out, "a wildcard with an issuer of its own holds unlisted portals only") {
		t.Errorf("typed name refusal: %q", out)
	}
}
