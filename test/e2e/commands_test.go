package e2e

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const cmdName = "cmd.example.test"

// syncBuffer is a buffer two goroutines may use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// receiver is the push's far end without SSH: each push runs portal-red's
// own `receive` command, as the locked account would, on a pipe. The
// command is `push` and what the push replaces, joined by one space as SSH
// joins the words of a remote command.
type receiver struct {
	spool string
	down  bool // the public host cannot be reached
}

func (r *receiver) Push(ctx context.Context, _, expect string, file []byte) ([]byte, error) {
	return r.receive(ctx, "push "+expect, bytes.NewReader(file))
}

func (r *receiver) Status(ctx context.Context, _ string) ([]byte, error) {
	return r.receive(ctx, "status", bytes.NewReader(nil))
}

func (r *receiver) receive(ctx context.Context, command string, in io.Reader) ([]byte, error) {
	if r.down {
		return nil, errors.New("unreachable")
	}
	env := func(k string) string {
		if k == "SSH_ORIGINAL_COMMAND" {
			return command
		}
		return ""
	}
	var out bytes.Buffer
	redcmd.Run(ctx, []string{"receive", "--spool", r.spool}, env, in, &out, io.Discard)
	return out.Bytes(), nil
}

// records is the resolver the test supplies: every name has the loopback
// address, and a name has the CAA records the test has "published".
type records struct {
	mu  sync.Mutex
	caa map[string][]admin.CAARecord
}

func (r *records) Addresses(context.Context, names.Name) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func (r *records) CAA(_ context.Context, n names.Name) ([]admin.CAARecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.caa[n.String()], nil
}

func (r *records) NameServers(_ context.Context, z names.Name) ([]names.Name, error) {
	n, err := names.Parse("ns1." + z.String())
	return []names.Name{n}, err
}

func (r *records) DS(context.Context, names.Name) ([]string, error) {
	return []string{"12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"}, nil
}

func (r *records) publish(name, value string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.caa == nil {
		r.caa = map[string][]admin.CAARecord{}
	}
	r.caa[name] = []admin.CAARecord{{Flag: 0, Tag: "issue", Value: value}}
}

// field returns the word after flag in a printed command line.
func field(t *testing.T, out, flag string) string {
	t.Helper()
	words := strings.Fields(out)
	for i, w := range words {
		if w == flag && i+1 < len(words) {
			return words[i+1]
		}
	}
	t.Fatalf("no %s in:\n%s", flag, out)
	return ""
}

// Proves SPEC §15: the system is set up by commands alone. An operator's
// commands on the three machines, in the order SPEC §4 "Pairing" gives,
// publish a service at a name; removing the name ends it.
func TestCommandsEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	tmp := t.TempDir()
	redState, spool := filepath.Join(tmp, "red"), filepath.Join(tmp, "spool")
	blueState := filepath.Join(tmp, "blue")
	far := &receiver{spool: spool}
	dns := &records{}
	hooks := newRelayHooks(t)
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: clock.System(), Resolver: dns, Transport: far, KnownAuthority: knownTestAuthority}

	// portalgun runs one admin command and returns its exit status and output.
	portalgun := func(args ...string) (int, string) {
		t.Helper()
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &out, &out
		return admin.Run(ctx, e, args), out.String()
	}
	must := func(want int, args ...string) string {
		t.Helper()
		code, out := portalgun(args...)
		if code != want {
			t.Fatalf("portalgun %s: exit %d, want %d:\n%s", strings.Join(args, " "), code, want, out)
		}
		return out
	}
	portalRed := func(args ...string) (int, string) {
		t.Helper()
		var out, errs bytes.Buffer
		code := redcmd.Run(ctx, args, func(string) string { return "" }, strings.NewReader(""), &out, &errs)
		return code, out.String() + errs.String()
	}
	portalBlue := func(args ...string) (int, string) {
		t.Helper()
		var out, errs bytes.Buffer
		code := 0
		// Setup and wildcard-issuer reach the authority from the machine's
		// own address, not through the relay (phase P, D-13).
		hooks.setUp(func() { code = bluecmd.MainContext(ctx, args, strings.NewReader(""), &out, &errs) })
		return code, out.String() + errs.String()
	}

	service := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(rw, "service at %s", r.Host)
	}))
	t.Cleanup(service.Close)
	port := strconv.Itoa(service.Listener.Addr().(*net.TCPAddr).Port)
	listen := fmt.Sprintf("127.0.0.1:%d", tlsPort)

	// The public host, prepared by hand: the admin says what to run there.
	out := must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
	adminKey := field(t, out, "--admin-key")
	code, out := portalRed("init", "--zone", "example.test", "--admin-key", adminKey, "--state", redState)
	if code != 0 {
		t.Fatalf("portal-red init: exit %d: %s", code, out)
	}
	tunnelKey := strings.TrimSpace(out)
	var redLog, blueLog syncBuffer
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("portal-red log:\n%s\nportal-blue log:\n%s\nauthority log:\n%s", redLog.String(), blueLog.String(), authority.Log())
		}
	})
	redEnded := make(chan int, 1)
	running.Add(1)
	go func() {
		defer running.Done()
		redEnded <- redcmd.RunOptions(ctx, hooks.redOptions(), []string{"run", "--state", redState, "--spool", spool, "--listen", listen, "--listen-http", hooks.httpAddr},
			func(string) string { return "" }, strings.NewReader(""), io.Discard, &redLog)
	}()
	// A service that could not start says so here, not thirty seconds later
	// as a push without an answer.
	stillRunning := func() {
		t.Helper()
		select {
		case code := <-redEnded:
			t.Fatalf("portal-red run ended with status %d:\n%s", code, redLog.String())
		default:
		}
	}

	// Proves SPEC §9: a change is kept and reported as pending when red cannot be reached, and `push` sends it later.
	far.down = true
	out = must(3, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", tunnelKey)
	if !strings.Contains(out, "pending") {
		t.Fatalf("an unreachable red was not reported as pending:\n%s", out)
	}
	far.down = false
	if code, out := portalgun("push"); code != 0 {
		stillRunning()
		t.Fatalf("portalgun push: exit %d:\n%s", code, out)
	}

	// Pairing (SPEC §4): the invite goes to the private machine, the pairing string comes back.
	invite := strings.TrimSpace(must(0, "gateway", "show", "red1"))
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	// The services here are on ports: one account runs everything, so a socket
	// of the test's would be blue's own, which blue refuses (phase P, D-1).
	code, out = portalBlue("setup", invite, "--agree-tos", "--allow-ports", "--state", blueState,
		"--authority", frontURL(),
		"--authority-roots", filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem"))
	if code != 0 {
		t.Fatalf("portal-blue setup: exit %d: %s", code, out)
	}
	pair := strings.TrimSpace(out)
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
		bluecmd.MainOptions(ctx, hooks.blueOptions(bluecmd.Options{}), []string{"run", "--state", blueState, "--dial", listen},
			strings.NewReader(""), io.Discard, &blueLog)
	}()

	// A static name: pending until its records are found.
	out = must(0, "open", "--name", "cmd", "private", port, "--open")
	var caaValue string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, cmdName+". CAA 0 issue ") {
			caaValue = strings.Trim(strings.TrimPrefix(line, cmdName+". CAA 0 issue "), `"`)
		}
	}
	if caaValue == "" {
		t.Fatalf("open printed no CAA record:\n%s", out)
	}
	// Proves SPEC §8: a name is not activated until its CAA record is published.
	if code, out := portalgun("verify", cmdName); code != 1 {
		t.Fatalf("verify without records: exit %d:\n%s", code, out)
	}
	// Proves SPEC §9: the record `open` prints is the record `verify` requires.
	dns.publish(cmdName, caaValue)
	must(0, "verify", cmdName)

	// The name is served: through red, on a certificate blue obtained.
	w := &world{t: t}
	client := w.browser()
	defer client.CloseIdleConnections()
	var body string
	testutil.Eventually(t, 60*time.Second, "the name to be served", func() bool {
		resp, err := client.Get("https://" + cmdName + "/")
		if err != nil {
			client.CloseIdleConnections()
			return false
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		body = string(b)
		return resp.StatusCode == 200
	})
	if body != "service at "+cmdName {
		t.Fatalf("the service answered %q", body)
	}

	if out := must(0, "list"); !strings.Contains(out, cmdName) || !strings.Contains(out, "active") {
		t.Fatalf("name list:\n%s", out)
	}

	// Proves SPEC §4: blue's signed report reaches the admin through red, and with it `check` finds a healthy system healthy.
	dns.publish("example.test", ";") // the zone's own record, which forbids all issuance
	var checked string
	testutil.Eventually(t, 40*time.Second, "check to find nothing that needs attention", func() bool {
		var code int
		code, checked = portalgun("check")
		return code == 0
	})
	if !strings.Contains(checked, "nothing needs attention") {
		t.Fatalf("check:\n%s", checked)
	}
	// Proves SPEC §6 ("Proposed for phase N"): what a machine serves is read with `portalgun status`: the name and its port.
	// The report that holds the grant and the certificate follows the first
	// one by ten seconds or so; a report made sooner is not held against the
	// portal, which is why `check` was already content.
	var shown string
	testutil.Eventually(t, 40*time.Second, "status to show the portal's grant and its certificate", func() bool {
		shown = must(0, "status")
		return strings.Contains(shown, "private") && strings.Contains(shown, cmdName) && strings.Contains(shown, "the newest") &&
			strings.Contains(shown, "serves "+cmdName+": open, port "+port)
	})
	if strings.Contains(shown, "not the newest") {
		t.Fatalf("the portal's newest report does not hold what the admin last signed:\n%s", shown)
	}
	// Proves SPEC §6: an open portal on a port carries no warning in status.
	if strings.Contains(shown, "serves "+cmdName+": open, port "+port+", reachable by any local account") {
		t.Fatalf("an open portal is said to be reachable by any local account:\n%s", shown)
	}
	must(0, "check")

	// Proves SPEC §8: a CAA record that is no longer the one the registry expects fails `check`, and the finding reaches the notify command on standard input.
	// The notify program must sit where nobody else could have put it.
	bin := testutil.PrivateDir(t)
	notified := filepath.Join(bin, "notified")
	notify := filepath.Join(bin, "notify")
	if err := os.WriteFile(notify, []byte("#!/bin/sh\ncat > "+notified+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	dns.publish(cmdName, "ca.example.test")
	out = must(1, "check", "--notify", notify)
	if !strings.Contains(out, "portal "+cmdName) {
		t.Fatalf("check did not name the changed record:\n%s", out)
	}
	if told, err := os.ReadFile(notified); err != nil || !strings.Contains(string(told), "portal "+cmdName) {
		t.Fatalf("the notify command was not given the finding: %q, %v", told, err)
	}
	dns.publish(cmdName, caaValue)
	must(0, "check")

	// Proves SPEC §10: when a grant removes a name, red refuses new connections for it.
	out = must(0, "close", cmdName)
	if !strings.Contains(out, "backup") {
		t.Errorf("close did not say a new backup is due:\n%s", out)
	}
	testutil.Eventually(t, 20*time.Second, "the removed name to stop being served", func() bool {
		client.CloseIdleConnections()
		resp, err := client.Get("https://" + cmdName + "/")
		if err == nil {
			resp.Body.Close()
		}
		return err != nil
	})
}
