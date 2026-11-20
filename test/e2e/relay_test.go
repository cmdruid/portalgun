package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The relay and the confined machine end to end ("Proposed for phase P",
// D-5, D-10 to D-14).

// relayAsk sends one CONNECT for host on the front's port to the world's
// relay, as machine key signs it for minute (no Proxy-Authorization when
// key is nil), and returns the status, the body of a refusal, and on 200
// the open connection, which the caller closes.
func relayAsk(t *testing.T, h *relayHooks, key ed25519.PrivateKey, host string, minute int64) (int, string, net.Conn) {
	t.Helper()
	c, err := net.DialTimeout("tcp", h.httpAddr, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	target := host + ":" + strconv.Itoa(int(front.Port))
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if key != nil {
		pub := signed.EncodeText(key.Public().(ed25519.PublicKey))
		m := strconv.FormatInt(minute, 10)
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		n := signed.EncodeText(nonce)
		sig := ed25519.Sign(key, []byte("portalgun-relay|"+host+"|"+m+"|"+n))
		cred := base64.StdEncoding.EncodeToString([]byte(pub + ":" + m + "." + n + "." + signed.EncodeText(sig)))
		req += "Proxy-Authorization: Basic " + cred + "\r\n"
	}
	req += "\r\n"
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		c.Close()
		t.Fatalf("CONNECT %s: %v", host, err)
	}
	if resp.StatusCode == http.StatusOK {
		_ = c.SetDeadline(time.Time{})
		return resp.StatusCode, "", c
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	c.Close()
	return resp.StatusCode, string(body), nil
}

// failedOnce is status's line of a certificate whose attempts failed.
var failedOnce = regexp.MustCompile(`(?m)^machine private: certificate held\.example\.test: .*failures [1-9]`)

func nowMinute() int64 { return time.Now().Unix() / 60 }

// handPair is the pairing string of a machine whose key the test holds,
// with its account at account: a machine that need not run for red to know
// it.
func handPair(t *testing.T, key ed25519.PrivateKey, account string) string {
	t.Helper()
	fp := sha256.Sum256(key.Public().(ed25519.PublicKey))
	p, err := (&pairing.Pair{Format: pairing.PairFormat, PortalKey: signed.EncodeText(key.Public().(ed25519.PublicKey)),
		CertificateKey: signed.EncodeText(fp[:]), Authority: "ca.example.test", Account: account,
		AllowPorts: true, HostConfines: true}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func newMachineKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Proves SPEC §11 ("Proposed for phase P"): the gateway's relay, on the pushed file in force, refuses a machine's request for another machine's authority host and for a host its grant does not list, one with no credential and one signed for a minute out of the window, each with the one answer of a refusal before a signature, 407 credential; it carries a listed host; and it cuts that relay when the machine leaves the pushed file (D-12.3, D-12.4).
func TestRelayRefusalsEndToEnd(t *testing.T) {
	w := startCmdWorld(t)
	// The second machine's account is at another authority, which the
	// admin's table holds too, so that its grant lists that host.
	w.env.KnownAuthority = func(h string) bool { return h == testutil.FrontHost || h == "ca.example.test" }
	k1, k2 := newMachineKey(t), newMachineKey(t)
	w.register("one", handPair(t, k1, "https://"+testutil.FrontHost+":"+strconv.Itoa(int(front.Port))+"/my-account/1"))
	w.register("two", handPair(t, k2, "https://ca.example.test/acct/2"))

	cases := []struct {
		what   string
		key    ed25519.PrivateKey
		host   string
		minute int64
		status int
		word   string
	}{
		{"another machine's authority host", k1, "ca.example.test", nowMinute(), 407, "credential\n"},
		{"a host no grant lists", k1, "unlisted.example.test", nowMinute(), 407, "credential\n"},
		{"no credential", nil, testutil.FrontHost, nowMinute(), 407, "credential\n"},
		{"a stale minute", k1, testutil.FrontHost, nowMinute() - 10, 407, "credential\n"},
		{"a machine's host from the other machine", k2, testutil.FrontHost, nowMinute(), 407, "credential\n"},
	}
	before := front.Counts().Relayed
	for _, c := range cases {
		status, body, conn := relayAsk(t, w.hooks, c.key, c.host, c.minute)
		if conn != nil {
			conn.Close()
		}
		if status != c.status || body != c.word {
			t.Errorf("%s: %d %q, want %d %q", c.what, status, body, c.status, c.word)
		}
	}
	if got := front.Counts().Relayed; got != before {
		t.Errorf("a refused request reached the authority: %d connections", got-before)
	}

	status, _, conn := relayAsk(t, w.hooks, k1, testutil.FrontHost, nowMinute())
	if status != 200 {
		t.Fatalf("the listed host: %d", status)
	}
	defer conn.Close()
	testutil.Eventually(t, 10*time.Second, "the relay to reach the authority", func() bool { return front.Counts().Relayed > before })
	if ended(conn) {
		t.Fatal("the relay ended before the machine was removed")
	}
	w.must(0, "machine", "rm", "one")
	testutil.Eventually(t, 20*time.Second, "the removed machine's relay to be cut", func() bool { return ended(conn) })
}

// Proves SPEC §5 ("Proposed for phase P"): run's start-up self-test on a host whose unit does not confine the network: a machine set up normally exits 3 (its own status, not restarted by the unit) with the one fixed sentence, having started nothing, and the gateway never sees it; one set up with --allow-unconfined runs, and status and machine list say it runs unconfined (D-14, D-1, D-2).
func TestUnconfinedRefusedEndToEnd(t *testing.T) {
	w := startCmdWorld(t)
	w.hooks.expectNoCertificate()
	w.register("tight", w.setUp("tight", true))
	opts := w.hooks.blueOptions(bluecmd.Options{SendProbe: unconfinedProbe})
	var out, errs bytes.Buffer
	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	code := bluecmd.MainOptions(ctx, opts, []string{"run", "--state", w.blueState("tight"), "--dial", redAddr()},
		strings.NewReader(""), &out, &errs)
	const want = "portal-blue: the unit does not confine the network; nothing was started; only a machine set up with --allow-unconfined runs on such a host\n"
	if code != 3 || out.Len() != 0 || !strings.HasSuffix(errs.String(), want) {
		t.Fatalf("run: exit %d, stdout %q, stderr %q", code, out.String(), errs.String())
	}
	if st := w.must(0, "status"); !strings.Contains(st, "machine tight: no report\n") || strings.Contains(st, "machine tight: the gateway says connected") {
		t.Fatalf("status after the refusal:\n%s", st)
	}

	w.probe = unconfinedProbe
	w.addMachine("loose", w.setUpWith("loose", "--allow-ports", "--allow-unconfined"))
	testutil.Eventually(t, 60*time.Second, "status to say the machine runs unconfined", func() bool {
		return strings.Contains(w.must(0, "status"), "machine loose: its report says its unit does not confine the network\n")
	})
	if l := w.must(0, "machine", "list"); !strings.Contains(l, "loose\t") || !strings.Contains(l, "\tports\tunconfined\n") {
		t.Fatalf("machine list:\n%s", l)
	}
}

// Proves SPEC §11 ("Proposed for phase P"): a machine's fifth relay at once is refused 429 with the word limit, the machine's own certificate attempt is refused with it, and once the four close the certificate job recovers by itself (D-12.6).
func TestRelayLimitEndToEnd(t *testing.T) {
	w := startCmdWorld(t)
	w.addMachine("private", w.setUp("private", true))
	key := machineKey(t, w.blueState("private"))
	var held []net.Conn
	for i := range 4 {
		status, body, conn := relayAsk(t, w.hooks, key, testutil.FrontHost, nowMinute())
		if status != 200 {
			t.Fatalf("relay %d: %d %q", i+1, status, body)
		}
		held = append(held, conn)
	}
	if status, body, _ := relayAsk(t, w.hooks, key, testutil.FrontHost, nowMinute()); status != 429 || body != "limit\n" {
		t.Fatalf("the fifth relay: %d %q", status, body)
	}
	svc := newHostService(t, "held")
	w.openName("private", "held", svc.port, "--open")
	testutil.Eventually(t, 90*time.Second, "the machine's attempt to fail at the limit", func() bool {
		return failedOnce.MatchString(w.must(0, "status"))
	})
	if code, _, _ := getOnce("held.example.test", "/"); code == 200 {
		t.Fatal("served while every relay of the machine was taken")
	}
	for _, c := range held {
		c.Close()
	}
	testutil.Eventually(t, 180*time.Second, "the certificate once the relays closed", func() bool {
		code, _, _ := getOnce("held.example.test", "/")
		return code == 200
	})
}

// Proves SPEC §11 ("Proposed for phase P"): with the most certificates a machine holds, 40 names and the machine's wildcard, 41, all due at once when it starts, the machine's relays stay well inside the gateway's 64 an hour, and none is refused (D-12.6).
func TestRelayManyCertificatesEndToEnd(t *testing.T) {
	w := startCmdWorld(t, sitesBase)
	w.register("private", w.setUp("private", true))
	svc := newHostService(t, "many")
	var names []string
	for i := range 40 {
		label := fmt.Sprintf("n%02d", i)
		w.openName("private", label, svc.port, "--open")
		names = append(names, label+".example.test")
	}
	out := w.must(0, "machine", "wildcard", "private", "--label", "sites")
	value, _ := caaValue(out, sitesBase)
	if value == "" {
		t.Fatalf("machine wildcard printed no CAA record:\n%s", out)
	}
	w.dns.publish(sitesBase, value)
	w.must(0, "verify", "*."+sitesBase)

	before := w.hooks.relayed()
	start := time.Now()
	// Every certificate is due when the machine starts.
	w.runMachine("private")
	testutil.Eventually(t, 8*time.Minute, "all 41 certificates", func() bool {
		return len(heldCert.FindAllString(w.must(0, "status"), -1)) == 41
	})
	for _, n := range names {
		if code, _, _ := getOnce(n, "/"); code != 200 {
			t.Fatalf("%s not served", n)
		}
	}
	used := w.hooks.relayed() - before
	t.Logf("41 certificates obtained in %v through %d relays", time.Since(start).Round(time.Second), used)
	if used >= 64 {
		t.Errorf("%d relays for 41 certificates: the hour's 64 are spent", used)
	}
	if strings.Contains(w.redLog.String(), "relay refused") {
		t.Errorf("red refused a relay:\n%s", w.redLog.String())
	}
}

// heldCert is status's line of a certificate in hand.
var heldCert = regexp.MustCompile(`(?m)^machine private: certificate [^ ]+( \(wildcard\))?: expires [0-9]{4}-`)

// Proves SPEC §5 ("Proposed for phase P"): with the gateway down while a certificate is due, the machine tries again by the library's back-off, never in a tight loop, dials nothing but the gateway's address and reaches the authority no other way; once the gateway is back the certificate is obtained (D-10, D-12).
func TestGatewayDownCertificateDueEndToEnd(t *testing.T) {
	w := startWorld(t, "due.example.test", func(o *worldOptions) { o.relayOff = true }, withBlueConfig(func(c *blue.Config) {
		c.CertRestartEvery = time.Second
		c.ReconnectMax = 2 * time.Second
	}))
	app := mustName(t, "due.example.test")
	testutil.Eventually(t, 30*time.Second, "a first attempt refused at the relay", func() bool { return len(w.hooks.attemptGroups(5*time.Second)) >= 1 })
	w.stopRed()
	// The gateway is down; port 80 still answers by closing, to see when the
	// machine tries again.
	stop := w.hooks.refuseRelay()
	testutil.Eventually(t, 3*time.Minute, "a second attempt", func() bool { return len(w.hooks.attemptGroups(5*time.Second)) >= 2 })
	stop()
	g := w.hooks.attemptGroups(5 * time.Second)
	t.Logf("attempts at the relay: %d connections in %d attempts, the second %v after the first", len(w.hooks.attempts), len(g), g[1].Sub(g[0]).Round(time.Second))
	if gap := g[1].Sub(g[0]); gap < 30*time.Second {
		t.Errorf("the second attempt came %v after the first: not the library's back-off", gap)
	}
	if slices.Contains(w.blue.Serving(), app) {
		t.Fatal("served with no certificate")
	}
	w.hooks.mu.Lock()
	w.hooks.off = false
	w.hooks.mu.Unlock()
	w.startRed()
	testutil.Eventually(t, 3*time.Minute, "the certificate once the gateway is back", func() bool { return slices.Contains(w.blue.Serving(), app) })
}

// Proves SPEC §5 ("Proposed for phase P"): portal-blue as built, its own process, obtains a certificate for a name of its own by TLS-ALPN through the tunnel and a wildcard portal's by DNS-01, with every request to the authority through the gateway's relay, while it holds no listening socket and no UDP socket, and every connection it opens is to the gateway's address or a service it serves (D-5, D-10, D-11, D-12).
func TestConfinedProcessEndToEnd(t *testing.T) {
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "portal-blue")
	build := exec.Command("go", "build", "-trimpath", "-o", bin, "./test/programs/portal-blue")
	build.Dir = root
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	w := startCmdWorld(t, sitesBase)
	w.register("private", w.setUp("private", true))
	own, sites := newHostService(t, "own"), newHostService(t, "sites")
	w.openName("private", "own", own.port, "--open")
	out := w.must(0, "open", "private", sites.port, "--open", "--wildcard", "sites")
	value, _ := caaValue(out, sitesBase)
	w.dns.publish(sitesBase, value)
	w.must(0, "verify", "*."+sitesBase)

	var log syncBuffer
	cmd := exec.Command(bin, "run", "--state", w.blueState("private"), "--dial", redAddr())
	cmd.Env = []string{
		"PORTALGUN_TEST_RELAY_PORT=" + strconv.Itoa(int(w.hooks.httpPort)),
		"PORTALGUN_TEST_AUTHORITY_PORT=" + strconv.Itoa(int(front.Port)),
		"PORTALGUN_TEST_PROBE=confined",
	}
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("portal-blue (process) log:\n%s", log.String())
		}
	})
	allowed := []string{redAddr(), w.hooks.httpAddr, "127.0.0.1:" + own.port, "127.0.0.1:" + sites.port}
	var bad []string
	seen := 0
	look := func() {
		b, n, err := blueSockets(cmd.Process.Pid, allowed)
		if err != nil {
			t.Fatalf("reading the process's sockets: %v", err)
		}
		bad = append(bad, b...)
		seen = max(seen, n)
	}
	testutil.Eventually(t, 120*time.Second, "the name of its own and a name under the wildcard served", func() bool {
		look()
		a, _, _ := getOnce("own.example.test", "/")
		b, _, _ := getOnce("alpha."+sitesBase, "/")
		return a == 200 && b == 200
	})
	look()
	// The look sees the process's sockets at all: its tunnel at least.
	if seen == 0 {
		t.Fatal("no inet socket of the process was seen")
	}
	t.Logf("at most %d inet sockets of the process seen at once", seen)
	if len(bad) != 0 {
		t.Fatalf("the process held sockets it must not: %q", slices.Compact(slices.Sorted(slices.Values(bad))))
	}
}

// blueSockets returns what of process pid's inet sockets breaks the
// confinement: a TCP listener, any UDP socket, or a TCP connection whose
// far end is not in allowed ("127.0.0.1:port"); and how many inet sockets
// it holds.
func blueSockets(pid int, allowed []string) ([]string, int, error) {
	fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return nil, 0, err
	}
	inodes := map[string]bool{}
	for _, fd := range fds {
		l, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name()))
		if err == nil && strings.HasPrefix(l, "socket:[") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]")] = true
		}
	}
	var bad []string
	n := 0
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", pid, proto))
		if err != nil {
			return nil, 0, err
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 10 || !inodes[f[9]] {
				continue
			}
			n++
			local, remote := procAddr(f[1]), procAddr(f[2])
			switch {
			case strings.HasPrefix(proto, "udp"):
				bad = append(bad, proto+" socket "+local)
			case f[3] == "0A":
				bad = append(bad, proto+" listener "+local)
			case !slices.Contains(allowed, remote):
				bad = append(bad, proto+" connection to "+remote)
			}
		}
	}
	return bad, n, nil
}

// procAddr reads an address of /proc/net/tcp: hex address, each 32-bit
// word in the host's order (little-endian here), a colon, hex port.
func procAddr(s string) string {
	h, p, ok := strings.Cut(s, ":")
	raw, err := hex.DecodeString(h)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil || err2 != nil || len(raw)%4 != 0 {
		return s
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	a, ok := netip.AddrFromSlice(raw)
	if !ok {
		return s
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(port)).String()
}
