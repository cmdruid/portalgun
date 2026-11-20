package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/hello"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// Proves SPEC §6 ("Proposed for phase P"): a machine set up without --allow-ports takes sockets only: `machine list` says so, the admin refuses a port for it with the fixed sentence, and a grant that leads to a port, signed for a machine whose pairing string falsely claimed ports, is refused whole by blue with the fixed reason, shown by `status`, while the grant it held stays in force (D-1, D-2, D-3, D-6).
func TestSocketsOnlyEndToEnd(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the socket's owner must not be root")
	}
	w := startCmdWorld(t)
	w.addMachine("jail", w.setUp("jail", false))
	// The second machine is set up sockets-only too, but its pairing string
	// is changed to claim ports before the admin reads it: the admin then
	// signs it grants that lead to ports, as a forged pairing string would
	// make it.
	p, err := pairing.ParsePair(w.setUp("liar", false))
	if err != nil {
		t.Fatal(err)
	}
	if p.AllowPorts {
		t.Fatal("setup without --allow-ports printed a pairing string that allows ports")
	}
	p.AllowPorts = true
	forged, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}
	w.addMachine("liar", forged)

	list := w.must(0, "machine", "list")
	var jailLine, liarLine string
	for _, l := range strings.Split(list, "\n") {
		switch {
		case strings.HasPrefix(l, "jail\t"):
			jailLine = l
		case strings.HasPrefix(l, "liar\t"):
			liarLine = l
		}
	}
	if !strings.HasSuffix(jailLine, "\tsockets-only") || !strings.HasSuffix(liarLine, "\tports") {
		t.Fatalf("machine list:\n%s", list)
	}

	// Proves SPEC §6 ("Proposed for phase P"): open to a port on a machine that takes sockets only is refused at the admin with the fixed sentence (D-6).
	const refusal = "portalgun: refused: this machine takes sockets only; it was set up without --allow-ports\n"
	if code, out := w.run("", "open", "jail", "8080", "--open", "--name", "notes"); code != 1 || out != refusal {
		t.Fatalf("open jail 8080: exit %d, %q", code, out)
	}

	// The liar first holds a socket portal. One account runs everything
	// here, so the socket is blue's own and blue answers 502 without
	// reaching it: the grant is in force, and the name is served by blue.
	sockDir := filepath.Join(t.TempDir(), "svc")
	if err := os.Mkdir(sockDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "notes.sock")
	sln, err := hello.ListenSocket(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	ssrv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	go func() { _ = ssrv.Serve(sln) }()
	t.Cleanup(func() { ssrv.Close() })
	w.openName("liar", "notes", sockPath, "--open")
	testutil.Eventually(t, 90*time.Second, "the socket portal to be served", func() bool {
		code, _, _ := getOnce("notes.example.test", "/")
		return code == http.StatusBadGateway
	})
	var status string
	testutil.Eventually(t, 60*time.Second, "status to show the grant in force", func() bool {
		status = w.must(0, "status")
		return strings.Contains(status, "machine liar: serves notes.example.test: open, socket "+sockPath) &&
			strings.Contains(status, "the newest")
	})
	held := grantSerialIn(t, status, "liar")

	// Then a port.
	svc := newHostService(t, "ported")
	w.openName("liar", "ported", svc.port, "--open")
	testutil.Eventually(t, 60*time.Second, "status to show the grant refused whole", func() bool {
		status = w.must(0, "status")
		return strings.Contains(status, "machine liar: last refusal at ") &&
			strings.Contains(status, "leads to a port, and this machine takes sockets only")
	})
	if got := grantSerialIn(t, status, "liar"); got != held || !strings.Contains(status, "machine liar: holds grant serial "+held+", issued, but not the newest") {
		t.Fatalf("after the refusal the machine holds serial %s, want %s still:\n%s", got, held, status)
	}
	// The old grant stays in force: its name is served, the port's is not,
	// and blue never connected to the port.
	if code, _, _ := getOnce("notes.example.test", "/"); code != http.StatusBadGateway {
		t.Fatalf("the socket portal after the refusal: %d", code)
	}
	if code, _, _ := getOnce("ported.example.test", "/"); code != 0 {
		t.Fatalf("the port portal of a refused grant answered %d", code)
	}
	if svc.count() != 0 {
		t.Fatal("a machine that takes sockets only connected to a port")
	}
}

// grantSerialIn returns the serial of the grant status says machine holds.
func grantSerialIn(t *testing.T, status, machine string) string {
	t.Helper()
	prefix := "machine " + machine + ": holds grant serial "
	for _, l := range strings.Split(status, "\n") {
		if rest, ok := strings.CutPrefix(l, prefix); ok {
			serial, _, _ := strings.Cut(rest, ",")
			return serial
		}
	}
	t.Fatalf("status shows no grant held by %s:\n%s", machine, status)
	return ""
}

// machineKey reads a machine's key from its state directory, as blue does.
func machineKey(t *testing.T, stateDir string) ed25519.PrivateKey {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, "keys", "portal.pem"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatal("the machine key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ed, ok := k.(ed25519.PrivateKey)
	if !ok {
		t.Fatal("the machine key is not Ed25519")
	}
	return ed
}

// Proves SPEC §11 ("Proposed for phase P"): a machine key that reconnects in a tight loop has its fifth tunnel refused once the key is proven, and the tunnel then up is not displaced (P-C16).
func TestReconnectPaceEndToEnd(t *testing.T) {
	// Once displaced, the world's own blue waits longer than the test runs
	// before it tries again: only the test's tunnels reconnect.
	w := startWorld(t, "pace.example.test", withBlueConfig(func(c *blue.Config) {
		c.ReconnectMin, c.ReconnectMax = 10*time.Minute, 10*time.Minute
	}))
	// The test is over before a certificate is due (phase P, D-12).
	w.hooks.expectNoCertificate()
	testutil.Eventually(t, 30*time.Second, "the machine's first tunnel", func() bool { return w.red.Connected(w.keys.Portal) })
	id, err := tunnel.NewIdentity(machineKey(t, w.blueDir.Path()))
	if err != nil {
		t.Fatal(err)
	}
	dial := func() (*tunnel.Blue, error) {
		conn, err := net.Dial("tcp", redAddr())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		b, err := tunnel.Dial(ctx, conn, tunnelName, id, func([]byte, signed.PublicKey) error { return nil }, tunnel.Config{})
		if err != nil {
			conn.Close()
			return nil, err
		}
		t.Cleanup(func() { b.Close() })
		return b, nil
	}
	// The world's blue had the first; three more are within the burst.
	var live *tunnel.Blue
	for i := 2; i <= 4; i++ {
		b, err := dial()
		if err != nil {
			t.Fatalf("tunnel %d, within the burst of four: %v", i, err)
		}
		live = b
		testutil.Eventually(t, 10*time.Second, "red to count the displacement", func() bool {
			n, ok := w.red.Note(w.keys.Portal)
			return ok && n.Displaced == i-1
		})
	}
	if _, err := dial(); err == nil {
		t.Fatal("a fifth tunnel within fifteen seconds was accepted")
	}
	select {
	case <-live.Done():
		t.Fatal("the refused fifth tunnel displaced the live one")
	default:
	}
	if n, _ := w.red.Note(w.keys.Portal); n.Displaced != 3 || !w.red.Connected(w.keys.Portal) {
		t.Fatalf("after the refusal: %d displacements, connected %v", n.Displaced, w.red.Connected(w.keys.Portal))
	}
}
