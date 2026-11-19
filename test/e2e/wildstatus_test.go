package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// A wildcard and a fixed name; `portalgun status` is asked
// what the portal serves.
func TestWildcardStatusServesEndToEnd(t *testing.T) {
	lg := &blueLog{}
	w, _ := startWildcardWorld(t, wnStatic, wnLabel, wnFixedOpen, "", lg, func(c *blue.Config) {
		c.ConfirmAfter = quickConfirm
		// More than a second apart, as blue's reports always are (ten
		// seconds, unless a test shortens it): a report's time is in whole
		// seconds, and the admin keeps only a report later than the one it
		// holds.
		c.ReportSoon = 1100 * time.Millisecond
	})
	fixedPort := w.service.Listener.Addr().(*net.TCPAddr).Port

	w.push(w.wnGrant(w.adminNow()+100, fixedPort))
	testutil.Eventually(t, 60*time.Second, "blue to serve the fixed names", func() bool {
		return len(w.blue.Serving()) > 1
	})

	// The admin's side, as in TestWildcardAlarmAndCheckEndToEnd.
	env := admin.Env{Dir: filepath.Join(t.TempDir(), "admin"), Clock: w.clock, Resolver: &records{}}
	portalgun := func(args ...string) (int, string) {
		t.Helper()
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &out, &out
		return admin.Run(context.Background(), e, args), out.String()
	}
	must := func(args ...string) string {
		t.Helper()
		code, out := portalgun(args...)
		if code != 0 {
			t.Fatalf("portalgun %s: exit %d:\n%s", strings.Join(args, " "), code, out)
		}
		return out
	}
	out := must("gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
	adminKey, err := signed.ParsePublicKey(signed.ECDSAP256, field(t, out, "--admin-key"))
	if err != nil {
		t.Fatal(err)
	}
	_, redPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	redSigner, err := signed.Ed25519Signer(redPriv)
	if err != nil {
		t.Fatal(err)
	}
	pushRed, err := red.New(red.Config{TunnelName: mustName(t, tunnelName), AdminKey: adminKey, Key: redPriv, Clock: w.clock})
	if err != nil {
		t.Fatal(err)
	}
	env.Transport = &statusOnly{pushDirect: pushDirect{red: w.red, clock: w.clock}, pusher: &pushDirect{red: pushRed, clock: w.clock}}
	must("gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", redSigner.Public().String())
	pair, err := (&pairing.Pair{Format: pairing.PairFormat, PortalKey: w.keys.Portal.String(), CertificateKey: w.keys.CertificateKeyFingerprint,
		Authority: "ca.example.test", Account: "https://ca.example.test/acct/1", AllowPorts: true, HostConfines: true}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	// The pairing string and the account line come on standard input (phase P, D-2a).
	{
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(strings.TrimSpace(pair)+"\n"), &out, &out
		if code := admin.Run(context.Background(), e, []string{"machine", "add", "private", "--gateway", "red1"}); code != 0 {
			t.Fatalf("portalgun machine add: exit %d:\n%s", code, out.String())
		}
	}

	// Proves SPEC §8: the admin sees which names a machine serves and from where.
	// The registry of this test holds no such name (the test signs the
	// grant itself), so status has no state to show for it: "-".
	wantServes := "machine private: serves " + wnFixedOpen + ": -, port " + strconv.Itoa(fixedPort)
	testutil.Eventually(t, 30*time.Second, "status to show the fixed name served", func() bool {
		_, out := portalgun("status")
		return strings.Contains(out, wantServes)
	})
}
