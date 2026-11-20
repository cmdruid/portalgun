package bluecmd

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const within = 10 * time.Second

// lockedBuffer is a buffer safe to write from the program's goroutines
// while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type result struct {
	code           int
	stdout, stderr string
}

func runMain(t *testing.T, args ...string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var out, errb lockedBuffer
	code := MainContext(ctx, args, strings.NewReader(""), &out, &errb)
	return result{code: code, stdout: out.String(), stderr: errb.String()}
}

func newInvite(t *testing.T) string {
	t.Helper()
	pemBytes, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signed.ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	inv := &pairing.Invite{Format: pairing.Format, Tunnel: "tunnel.example.test", AdminKey: signer.Public().String()}
	s, err := inv.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startPebble(t *testing.T) *testutil.Pebble {
	t.Helper()
	dns, err := testutil.StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Stop() })
	p, err := testutil.StartPebble(testutil.PebbleOptions{WorkDir: t.TempDir(), TLSPort: 1, DNSAddr: dns.Addr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Stop() })
	return p
}

// pebbleRoots is the file that holds the root of the test authority's own
// HTTPS certificate.
func pebbleRoots(t *testing.T) string {
	t.Helper()
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")
}

// Proves SPEC §4 "Pairing" step 2 and §9: `portal-blue setup <invite>
// --agree-tos` makes the keys and the account and prints one pairing
// string; the invite may follow the flags; run again it prints the same
// string; the roots file is remembered for `run`.
func TestInitPrintsPairingString(t *testing.T) {
	p := startPebble(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	invite := newInvite(t)
	roots := pebbleRoots(t)
	r := runMain(t, "setup", invite, "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", roots, "--caa-identity", "ca.example.test")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if strings.Count(r.stdout, "\n") != 1 || !strings.HasSuffix(r.stdout, "\n") {
		t.Fatalf("output is not one line: %q", r.stdout)
	}
	pair, err := pairing.ParsePair(strings.TrimSuffix(r.stdout, "\n"))
	if err != nil {
		t.Fatalf("pairing string: %v", err)
	}
	if pair.Authority != "ca.example.test" {
		t.Fatalf("authority %q", pair.Authority)
	}

	again := runMain(t, "setup", "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", roots, invite)
	if again.code != 0 || again.stdout != r.stdout {
		t.Fatalf("second setup: exit %d, same output %v: %s", again.code, again.stdout == r.stdout, again.stderr)
	}

	dir, err := state.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := blue.LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RootsFile != roots || cfg.Profile != "shortlived" || cfg.DirectoryURL != p.DirectoryURL {
		t.Fatalf("config %+v", cfg)
	}

	// Proves SPEC §9 (Proposed, `portal-blue setup`): another invite is
	// refused, with a fixed line.
	other := runMain(t, "setup", newInvite(t), "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", roots)
	if other.code == 0 || other.stdout != "" || !strings.Contains(other.stderr, "another invite") {
		t.Fatalf("other invite: exit %d, stderr %q", other.code, other.stderr)
	}
}

// Proves SPEC §9 ("Proposed for phase P"): `setup` takes --allow-ports and
// --allow-unconfined, records each in the state directory and prints it in
// the pairing string; without them the machine takes sockets only and its
// host confines it (D-1, D-2). Run again without the flags it refuses as
// with another invite.
func TestSetupChoiceFlags(t *testing.T) {
	p := startPebble(t)
	roots := pebbleRoots(t)
	for _, c := range []struct {
		flags                  []string
		allowPorts, unconfined bool
	}{
		{nil, false, false},
		{[]string{"--allow-ports"}, true, false},
		{[]string{"--allow-unconfined"}, false, true},
		{[]string{"--allow-ports", "--allow-unconfined"}, true, true},
	} {
		stateDir := filepath.Join(t.TempDir(), "state")
		invite := newInvite(t)
		args := append([]string{"setup", invite, "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", roots, "--caa-identity", "ca.example.test"}, c.flags...)
		r := runMain(t, args...)
		if r.code != 0 {
			t.Fatalf("%q: exit %d: %s", c.flags, r.code, r.stderr)
		}
		pair, err := pairing.ParsePair(strings.TrimSuffix(r.stdout, "\n"))
		if err != nil {
			t.Fatalf("pairing string: %v", err)
		}
		if pair.AllowPorts != c.allowPorts || pair.HostConfines == c.unconfined {
			t.Fatalf("%q: pair allow_ports %v host_confines %v", c.flags, pair.AllowPorts, pair.HostConfines)
		}
		dir, err := state.Open(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := blue.LoadConfig(dir)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AllowPorts != c.allowPorts || cfg.HostConfines == c.unconfined {
			t.Fatalf("%q: config %+v", c.flags, cfg)
		}
		if len(c.flags) > 0 {
			again := runMain(t, "setup", invite, "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", roots)
			if again.code == 0 || again.stdout != "" || !strings.Contains(again.stderr, "another invite") {
				t.Fatalf("%q, then without: exit %d, stderr %q", c.flags, again.code, again.stderr)
			}
		}
	}
}

// Proves SPEC §4 "Pairing" step 2: without --agree-tos, setup opens no
// account and makes no key.
func TestInitNeedsAgreement(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	r := runMain(t, "setup", newInvite(t), "--state", stateDir, "--authority", "https://127.0.0.1:1/dir")
	if r.code == 0 || r.stdout != "" {
		t.Fatalf("exit %d, stdout %q", r.code, r.stdout)
	}
	if !strings.Contains(r.stderr, "subscriber agreement") {
		t.Fatalf("stderr %q", r.stderr)
	}
	if _, err := os.Lstat(stateDir); !os.IsNotExist(err) {
		t.Fatal("the state directory was made")
	}
}

// Proves AGENTS.md rule 2 and SPEC §9: a mangled invite is refused with a
// fixed line that does not repeat it, and nothing is made.
func TestInitMangledInvite(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	invite := newInvite(t)
	mangled := invite[:len(invite)-6] + "SECRET"
	r := runMain(t, "setup", mangled, "--agree-tos", "--state", stateDir)
	if r.code == 0 || r.stdout != "" {
		t.Fatalf("exit %d", r.code)
	}
	if strings.Contains(r.stderr, "SECRET") || strings.Contains(r.stderr, invite[20:40]) {
		t.Fatalf("stderr repeats the invite: %q", r.stderr)
	}
	if _, err := os.Lstat(stateDir); !os.IsNotExist(err) {
		t.Fatal("the state directory was made")
	}
}

// Proves SPEC §9: setup reaches the staging authority unless --production is given.
func TestSetupAuthority(t *testing.T) {
	for _, c := range []struct {
		name       string
		production bool
		authority  string
		want       string
	}{
		{"default", false, "", "https://acme-staging-v02.api.letsencrypt.org/directory"},
		{"production", true, "", "https://acme-v02.api.letsencrypt.org/directory"},
		{"another", false, "https://ca.example.test/dir", "https://ca.example.test/dir"},
	} {
		if got := setupAuthority(c.production, c.authority); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Proves SPEC §9 and AGENTS.md rule 2: a bad flag, a missing invite, an
// unknown command are answered with the fixed usage, exit 2, repeating
// nothing.
func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"SECRET-command"},
		{"setup", "--SECRET-flag", "x"},
		{"setup", "--agree-tos"},
		{"setup", "a", "b", "--agree-tos"},
		{"setup", "x", "--authority", "https://ca.example.test/", "--production", "--agree-tos"},
		{"setup", "x", "--staging", "--agree-tos"},
		{"setup", "x", "--production", "--staging", "--agree-tos"},
		{"run", "SECRET-arg"},
		{"run", "--dial", "SECRET host:1"},
		// Proves SPEC §9 ("Proposed for phase P"): run needs --dial, the gateway by address (D-11).
		{"run", "--state", "x"},
		// Proves SPEC §9 ("Proposed for phase P"): --dial is never a name (D-10).
		{"run", "--dial", "SECRET.example.test:443"},
		{"run", "--control", "x"},
	} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || !strings.HasPrefix(r.stderr, "usage: ") {
			t.Errorf("%q: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
}

// Proves SPEC §9: `portal-blue run` on a state directory that was never set
// up exits non-zero with a fixed line, and makes no directory.
func TestRunNotInitialised(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "state")
	r := runMain(t, "run", "--state", missing, "--dial", testGateway)
	if r.code != 1 || !strings.Contains(r.stderr, "run setup") || strings.Contains(r.stderr, missing) {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("run made the state directory")
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	r = runMain(t, "run", "--state", empty, "--dial", testGateway)
	if r.code != 1 || !strings.Contains(r.stderr, "run setup") {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
}

// Proves SPEC §9 (proposed, "The notify command and blue's alarm command"):
// `portal-blue run --alarm` with a program others could have changed, or one
// not named by an absolute path, exits 1 with a fixed line that does not
// repeat it, before anything is started: no state directory.
func TestRunAlarmProgramRefused(t *testing.T) {
	dir := t.TempDir()
	open := filepath.Join(dir, "alarm-open")
	if err := os.WriteFile(open, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, prog := range []string{open, "alarm-relative", filepath.Join(dir, "missing")} {
		missing := filepath.Join(t.TempDir(), "state")
		r := runMain(t, "run", "--state", missing, "--dial", testGateway, "--alarm", prog)
		if r.code != 1 || !strings.Contains(r.stderr, "portal-blue: the alarm program cannot be used") || strings.Contains(r.stderr, prog) {
			t.Fatalf("%s: exit %d, stderr %q", prog, r.code, r.stderr)
		}
		if strings.Count(r.stderr, "\n") != 1 {
			t.Fatalf("stderr %q; want one line", r.stderr)
		}
		if _, err := os.Lstat(missing); !os.IsNotExist(err) {
			t.Fatal("run made the state directory")
		}
	}
}

// Proves SPEC §9 and §10: `portal-blue run` on a set-up state directory
// starts while it tries to reach red and listens on nothing; the service
// stops cleanly when told to. (A run with a red and a grant is the
// integrator's end-to-end test.)
func TestRunStartsAndStops(t *testing.T) {
	p := startPebble(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	if r := runMain(t, "setup", newInvite(t), "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca.example.test"); r.code != 0 {
		t.Fatalf("setup: exit %d: %s", r.code, r.stderr)
	}

	// A red that accepts and never answers: the tunnel stays down.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var held []net.Conn
	var heldMu sync.Mutex
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			heldMu.Lock()
			held = append(held, c)
			heldMu.Unlock()
		}
	}()
	defer func() {
		heldMu.Lock()
		for _, c := range held {
			c.Close()
		}
		heldMu.Unlock()
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- MainOptions(ctx, confined(), []string{"run", "--state", stateDir, "--dial", silent.Addr().String()}, strings.NewReader(""), &out, &errb)
	}()

	testutil.Eventually(t, within, "the service started", func() bool {
		return strings.Contains(errb.String(), "service started")
	})
	// Proves SPEC §9 ("Proposed for phase P"): the self-test's outcome is logged once, before "service started" (D-14).
	wantOrder(t, errb.String(), "network confinement: confined (start-up test)")

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run exit %d: %s", code, errb.String())
		}
	case <-time.After(within):
		t.Fatal("run did not stop")
	}
}

// refusingAddr returns a loopback address where every connection is
// refused, for as long as the test runs: its port is held by a socket bound
// to it that never listens. A port merely closed again after the system
// chose it may be taken by another test's listener at any moment, and a
// connection to it then reaches that listener.
func refusingAddr(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	sa, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(sa.(*syscall.SockaddrInet4).Port))
}

// Proves SPEC §4: a machine started before red can be reached does not exit:
// it keeps trying until it is stopped.
func TestRunKeepsTryingWhenRedUnreachable(t *testing.T) {
	p := startPebble(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	if r := runMain(t, "setup", newInvite(t), "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca.example.test"); r.code != 0 {
		t.Fatalf("setup: exit %d: %s", r.code, r.stderr)
	}
	addr := refusingAddr(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- MainOptions(ctx, confined(), []string{"run", "--state", stateDir, "--dial", addr}, strings.NewReader(""), &out, &errb)
	}()

	testutil.Eventually(t, within, "three attempts to reach red", func() bool {
		return strings.Count(errb.String(), "red not reached") >= 3
	})
	select {
	case code := <-done:
		t.Fatalf("run exited with %d while red could not be reached: %s", code, errb.String())
	default:
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run exit %d: %s", code, errb.String())
		}
	case <-time.After(within):
		t.Fatal("run did not stop")
	}
}
