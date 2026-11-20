package bluecmd

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// testGateway is a gateway address for commands that stop before they dial.
const testGateway = "192.0.2.10:443"

// confined is the options of a run whose unit confines the network: both
// datagrams of the self-test are refused, and none is sent.
func confined() Options {
	return Options{SendProbe: func(netip.AddrPort) error { return syscall.EPERM }}
}

// unconfined is the options of a run whose unit does not confine the
// network: both sends "succeed", and none is sent.
func unconfined(sent *atomic.Int64) Options {
	return Options{SendProbe: func(netip.AddrPort) error { sent.Add(1); return nil }}
}

func TestParseDial(t *testing.T) {
	for _, c := range []struct {
		in string
		ok bool
	}{
		// Proves SPEC §9 ("Proposed for phase P"): --dial is the gateway's address, an IPv4 literal and its port (D-11).
		{"192.0.2.10:443", true},
		// Proves SPEC §9 ("Proposed for phase P"): --dial is the gateway's address, an IPv6 literal and its port (D-11).
		{"[2001:db8::10]:443", true},
		// Proves SPEC §9 ("Proposed for phase P"): --dial is never a name; run resolves nothing (D-10).
		{"tunnel.example.test:443", false},
		// Proves SPEC §9 ("Proposed for phase P"): --dial is never a name; run resolves nothing (D-10).
		{"localhost:443", false},
		// Proves SPEC §9 ("Proposed for phase P"): --dial is one literal of one family: no IPv4-mapped IPv6 address (D-11).
		{"[::ffff:192.0.2.10]:443", false},
		// Proves SPEC §9 ("Proposed for phase P"): --dial carries no zone (D-11).
		{"[fe80::1%eth0]:443", false},
		// Proves SPEC §9 ("Proposed for phase P"): --dial is not the unspecified address (D-11).
		{"0.0.0.0:443", false},
		// Proves SPEC §9 ("Proposed for phase P"): --dial has a port, and not 0 (D-11).
		{"192.0.2.10", false},
		// Proves SPEC §9 ("Proposed for phase P"): --dial has a port, and not 0 (D-11).
		{"192.0.2.10:0", false},
		// Proves SPEC §9 ("Proposed for phase P"): run needs --dial (D-11).
		{"", false},
		// Proves SPEC §9 ("Proposed for phase P"): --dial is at most 64 bytes.
		{"[2001:db8::10]:443" + strings.Repeat(" ", 60), false},
	} {
		if _, ok := parseDial(c.in); ok != c.ok {
			t.Errorf("%q: %v; want %v", c.in, ok, c.ok)
		}
	}
}

// setUpAt sets up a machine at a test authority in a new state directory,
// with extra flags, and returns the directory.
func setUpAt(t *testing.T, extra ...string) string {
	t.Helper()
	p := startPebble(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	args := append([]string{"setup", newInvite(t), "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca.example.test"}, extra...)
	if r := runMain(t, args...); r.code != 0 {
		t.Fatalf("setup: exit %d: %s", r.code, r.stderr)
	}
	return stateDir
}

// countingGateway is a listener that counts the connections made to it and
// closes each.
func countingGateway(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			c.Close()
		}
	}()
	return ln.Addr().String(), &n
}

// Proves SPEC §9 ("Proposed for phase P"): on a host whose unit does not
// confine the network, `run` of a machine set up without
// --allow-unconfined starts nothing: one fixed line naming the unit and the
// flag, exit 3 (its own, which the unit does not restart), the alarm program given "portal-blue alarm: unconfined",
// and the gateway never dialled (D-14).
func TestRunRefusesUnconfined(t *testing.T) {
	stateDir := setUpAt(t)
	gw, dialled := countingGateway(t)

	dir := testutil.PrivateDir(t)
	got := filepath.Join(dir, "alarms")
	prog := filepath.Join(dir, "alarm")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\nexec cat >> "+got+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	var sent atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var out, errb lockedBuffer
	code := MainOptions(ctx, unconfined(&sent), []string{"run", "--state", stateDir, "--dial", gw, "--alarm", prog}, strings.NewReader(""), &out, &errb)
	const want = "portal-blue: the unit does not confine the network; nothing was started; only a machine set up with --allow-unconfined runs on such a host\n"
	stderr := errb.String()
	if code != exitUnconfined || exitUnconfined != 3 || !strings.HasSuffix(stderr, want) || out.String() != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), stderr)
	}
	if sent.Load() != 2 {
		t.Fatalf("%d datagrams of the self-test; want 2", sent.Load())
	}
	if dialled.Load() != 0 {
		t.Fatalf("the gateway was dialled %d times", dialled.Load())
	}
	b, err := os.ReadFile(got)
	if err != nil || string(b) != "portal-blue alarm: unconfined\n" {
		t.Fatalf("the alarm program got %q (%v)", b, err)
	}
}

// Proves SPEC §9 ("Proposed for phase P"): a machine set up with
// --allow-unconfined runs on a host whose unit does not confine the
// network, and says so in its log once (D-14).
func TestRunAllowedUnconfined(t *testing.T) {
	stateDir := setUpAt(t, "--allow-unconfined")
	gw, dialled := countingGateway(t)

	var sent atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- MainOptions(ctx, unconfined(&sent), []string{"run", "--state", stateDir, "--dial", gw}, strings.NewReader(""), &out, &errb)
	}()
	testutil.Eventually(t, within, "the gateway dialled", func() bool { return dialled.Load() > 0 })
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run exit %d: %s", code, errb.String())
		}
	case <-time.After(within):
		t.Fatal("run did not stop")
	}
	if n := strings.Count(errb.String(), "network confinement: not confined; running because the machine was set up with --allow-unconfined"); n != 1 {
		t.Fatalf("the log says it runs unconfined %d times; want once:\n%s", n, errb.String())
	}
	wantOrder(t, errb.String(), "network confinement: not confined; running because the machine was set up with --allow-unconfined")
}

// wantOrder fails unless the log holds the self-test's line exactly once,
// and "service started" exactly once, after it.
func wantOrder(t *testing.T, log, line string) {
	t.Helper()
	i, j := strings.Index(log, line), strings.Index(log, "service started")
	if strings.Count(log, line) != 1 || strings.Count(log, "service started") != 1 || i < 0 || j < i {
		t.Fatalf("the log must say %q once and then \"service started\" once:\n%s", line, log)
	}
}
