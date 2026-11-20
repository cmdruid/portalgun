package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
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

// cmdWorld is the three programs set up and run by the operator's commands
// alone, on loopback against the shared test authority: one gateway, edge,
// whose red answers DNS for the challenge names given, and as many machines
// as the test adds. It is the world of the tests of phase P.
type cmdWorld struct {
	t      *testing.T
	ctx    context.Context
	tmp    string
	env    admin.Env
	dns    *records
	invite string
	redLog syncBuffer
	mu     sync.Mutex
	logs   map[string]*syncBuffer // each machine's blue log
	add    func(func())           // runs a program until the test ends
	hooks  *relayHooks            // the relay's test hooks and their checks
	// probe is the start-up self-test's send of the machines added next;
	// nil is confinedProbe.
	probe func(netip.AddrPort) error
}

// startCmdWorld sets up the gateway edge, with red's DNS answering for the
// challenge name of each wildcard base given.
func startCmdWorld(t *testing.T, bases ...string) *cmdWorld {
	t.Helper()
	// The directory first, so that it is removed after the programs ended.
	tmp := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })
	w := &cmdWorld{t: t, ctx: ctx, tmp: tmp, dns: &records{}, logs: map[string]*syncBuffer{}, hooks: newRelayHooks(t)}
	w.add = func(f func()) {
		running.Add(1)
		go func() { defer running.Done(); f() }()
	}
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	w.env = admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: keyDNS{w.dns}, Transport: &receiver{spool: spool},
		KnownAuthority: knownTestAuthority}
	t.Cleanup(func() {
		if t.Failed() {
			w.mu.Lock()
			defer w.mu.Unlock()
			t.Logf("portal-red log:\n%s", w.redLog.String())
			for name, l := range w.logs {
				t.Logf("portal-blue log of %s:\n%s", name, l.String())
			}
		}
	})

	dnsPort, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := "127.0.0.1:" + strconv.Itoa(dnsPort)
	for _, b := range bases {
		t.Cleanup(resolver.ForwardTXT("_acme-challenge."+b, dnsAddr))
	}

	out := w.must(0, "gateway", "add", "edge", "push@public.example.test", "--zone", "example.test", "--by-hand")
	adminKey := field(t, out, "--admin-key")
	var redOut, redErr bytes.Buffer
	if code := redcmd.Run(ctx, []string{"init", "--zone", "example.test", "--admin-key", adminKey, "--state", redState},
		func(string) string { return "" }, strings.NewReader(""), &redOut, &redErr); code != 0 {
		t.Fatalf("portal-red init: exit %d: %s", code, redErr.String())
	}
	tunnelKey := strings.TrimSpace(redOut.String())
	w.add(func() {
		redcmd.RunOptions(ctx, w.hooks.redOptions(), []string{"run", "--state", redState, "--spool", spool, "--listen", redAddr(),
			"--listen-http", w.hooks.httpAddr, "--listen-dns", dnsAddr},
			func(string) string { return "" }, strings.NewReader(""), io.Discard, &w.redLog)
	})
	w.must(0, "gateway", "add", "edge", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	w.invite = strings.TrimSpace(w.must(0, "gateway", "show", "edge"))
	return w
}

// run runs one admin command with stdin and returns its exit status and its
// standard output and error together.
func (w *cmdWorld) run(stdin string, args ...string) (int, string) {
	w.t.Helper()
	var out bytes.Buffer
	e := w.env
	e.Stdin, e.Stdout, e.Stderr = strings.NewReader(stdin), &out, &out
	return admin.Run(w.ctx, e, args), out.String()
}

// must runs one admin command and fails the test unless it exits with want.
func (w *cmdWorld) must(want int, args ...string) string {
	w.t.Helper()
	code, out := w.run("", args...)
	if code != want {
		w.t.Fatalf("portalgun %s: exit %d, want %d:\n%s", strings.Join(args, " "), code, want, out)
	}
	return out
}

// setUp runs `portal-blue setup` for a machine's state directory, with
// --allow-ports if allowPorts, and returns the pairing string it printed.
func (w *cmdWorld) setUp(machine string, allowPorts bool) string {
	w.t.Helper()
	var flags []string
	if allowPorts {
		flags = append(flags, "--allow-ports")
	}
	return w.setUpWith(machine, flags...)
}

// setUpWith runs `portal-blue setup` for a machine's state directory with
// the flags given, and returns the pairing string it printed.
func (w *cmdWorld) setUpWith(machine string, flags ...string) string {
	w.t.Helper()
	root, err := testutil.RepoRoot()
	if err != nil {
		w.t.Fatal(err)
	}
	args := []string{"setup", w.invite, "--agree-tos", "--state", w.blueState(machine),
		"--authority", frontURL(),
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")}
	args = append(args, flags...)
	var out, errs bytes.Buffer
	code := 0
	w.hooks.setUp(func() { code = bluecmd.MainContext(w.ctx, args, strings.NewReader(""), &out, &errs) })
	if code != 0 {
		w.t.Fatalf("portal-blue setup for %s: exit %d: %s", machine, code, errs.String())
	}
	return strings.TrimSpace(out.String())
}

func (w *cmdWorld) blueState(machine string) string { return filepath.Join(w.tmp, "blue-"+machine) }

// addMachine adds a machine set up with setUp under the name machine,
// with the pairing string pair on standard input, and runs its blue.
func (w *cmdWorld) addMachine(machine, pair string) string {
	w.t.Helper()
	out := w.register(machine, pair)
	w.runMachine(machine)
	return out
}

// register adds a machine under the name machine, with the pairing string
// pair on standard input, and does not run it.
func (w *cmdWorld) register(machine, pair string) string {
	w.t.Helper()
	code, out := w.run(pair+"\n", "machine", "add", machine, "--gateway", "edge")
	if code != 0 {
		w.t.Fatalf("portalgun machine add %s: exit %d:\n%s", machine, code, out)
	}
	return out
}

// runMachine runs a registered machine's blue until the test ends.
func (w *cmdWorld) runMachine(machine string) {
	w.t.Helper()
	log := &syncBuffer{}
	w.mu.Lock()
	w.logs[machine] = log
	w.mu.Unlock()
	opts := w.hooks.blueOptions(bluecmd.Options{SendProbe: w.probe})
	w.add(func() {
		bluecmd.MainOptions(w.ctx, opts, []string{"run", "--state", w.blueState(machine), "--dial", redAddr()},
			strings.NewReader(""), io.Discard, log)
	})
}

// openName opens a named portal with `open --name`, publishes the CAA record
// it printed and verifies it.
func (w *cmdWorld) openName(machine, label, dest string, flags ...string) {
	w.t.Helper()
	name := label + ".example.test"
	out := w.must(0, append([]string{"open", machine, dest, "--name", label}, flags...)...)
	value, _ := caaValue(out, name)
	if value == "" {
		w.t.Fatalf("open printed no CAA record for %s:\n%s", name, out)
	}
	w.dns.publish(name, value)
	w.must(0, "verify", name)
}

// hostService is a service on a port of its own that answers with its
// word, the Host it was asked and the path, and counts what it heard.
type hostService struct {
	word  string
	port  string
	mu    sync.Mutex
	heard int
}

func newHostService(t *testing.T, word string) *hostService {
	t.Helper()
	s := &hostService{word: word}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.heard++
		s.mu.Unlock()
		fmt.Fprintf(rw, "%s saw host=%s path=%s", word, r.Host, r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	s.port = strconv.Itoa(srv.Listener.Addr().(*net.TCPAddr).Port)
	return s
}

func (s *hostService) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heard
}

// tlsFrom opens a TLS connection to red naming serverName, from the
// loopback address src, offering protos, trusting only the test authority.
func tlsFrom(src, serverName string, protos ...string) (*tls.Conn, error) {
	roots, err := authority.IssuerRoots()
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	if src != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
	}
	if len(protos) == 0 {
		protos = []string{"http/1.1"}
	}
	return tls.DialWithDialer(d, "tcp", redAddr(), &tls.Config{ServerName: serverName, RootCAs: roots, NextProtos: protos, MinVersion: tls.VersionTLS12})
}

// getOnce asks https://host+path on a fresh HTTP/1.1 connection and returns
// the status, the body and the response's headers; status 0 when no answer
// came.
func getOnce(host, path string) (int, string, http.Header) {
	c, err := tlsFrom("", host)
	if err != nil {
		return 0, "", nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	req, err := http.NewRequest("GET", "https://"+host+path, nil)
	if err != nil {
		return 0, "", nil
	}
	if err := req.Write(c); err != nil {
		return 0, "", nil
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		return 0, "", nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}
