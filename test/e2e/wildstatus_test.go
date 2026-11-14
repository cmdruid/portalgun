package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// A wildcard with an account, a block of ports and a fixed name; the account
// maps a random name, and `portalgun status` is asked what the portal serves.
func TestWildcardStatusServesAndMapsEndToEnd(t *testing.T) {
	lg := &blueLog{}
	k := &reqWorld{t: t}
	k.socks.Store(&[]blue.Socket{})
	accounts := "root:x:0:0:root:/root:/bin/sh\nsvc:x:" + strconv.Itoa(svcUID) + ":" + strconv.Itoa(svcUID) + "::/home/svc:/bin/sh\n"
	w, _ := startWildcardWorld(t, wnStatic, wnLabel, wnFixedOpen, "", lg, func(c *blue.Config) {
		c.AccountFile = func() ([]byte, error) { return []byte(accounts), nil }
		c.Sockets = k.sockets
		c.DialPort = k.dial
		c.ConfirmAfter = quickConfirm
		c.OwnersEvery = 200 * time.Millisecond
		// More than a second apart, as blue's reports always are (ten
		// seconds, unless a test shortens it): a report's time is in whole
		// seconds, and the admin keeps only a report later than the one it
		// holds.
		c.ReportSoon = 1100 * time.Millisecond
	})
	fixedPort := w.service.Listener.Addr().(*net.TCPAddr).Port
	var rsvc *httptest.Server
	for {
		rsvc = httptest.NewServer(randomService())
		p := rsvc.Listener.Addr().(*net.TCPAddr).Port
		if (fixedPort < p || fixedPort > p+3) && p+3 <= 65535 {
			break
		}
		rsvc.Close()
	}
	t.Cleanup(rsvc.Close)
	port := rsvc.Listener.Addr().(*net.TCPAddr).Port

	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(runDir, "control.sock")
	var playing atomic.Int64
	srv, err := control.Listen(control.Config{Path: socket, Handler: bluecmd.ControlHandler(w.blue),
		Caller: func(*net.UnixConn) (control.Caller, bool) { return control.Caller{UID: uint32(playing.Load())}, true }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	blueRun := func(args ...string) {
		t.Helper()
		playing.Store(svcUID)
		var out, errs bytes.Buffer
		if code := bluecmd.MainOptions(context.Background(), bluecmd.Options{}, append(args, "--socket", socket), strings.NewReader(""), &out, &errs); code != 0 {
			t.Fatalf("portal-blue %v: exit %d: %s %s", args, code, out.String(), errs.String())
		}
	}

	w.push(w.wnGrant(w.adminNow()+100, fixedPort, port, wnRandA, wnRandB))
	k.listening(listener("127.0.0.1", fixedPort, svcUID), listener("127.0.0.1", port, svcUID))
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
	out := must("red", "init", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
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
	must("red", "init", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", redSigner.Public().String())
	pair, err := (&pairing.Pair{Format: pairing.Format, PortalKey: w.keys.Portal.String(), CertificateKey: w.keys.CertificateKeyFingerprint,
		Authority: "ca.example.test", Account: "https://ca.example.test/acct/1", Formats: []int{1}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	must("blue", "add", "private", "--red", "red1", "--pair", pair)

	hasLine := func(out, kind, name string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "portal private: "+kind+" "+name+":") {
				return l
			}
		}
		return ""
	}
	statusWait := func(wait string, ok func(out string) bool) string {
		t.Helper()
		var out string
		testutil.Eventually(t, 30*time.Second, wait, func() bool {
			_, out = portalgun("status")
			return ok(out)
		})
		return out
	}
	// Proves SPEC §8: the admin sees which names a portal serves and from where, and which are mapped.
	wantServes := "portal private: serves " + wnFixedOpen + ": port " + strconv.Itoa(fixedPort) + ", owner " + strconv.Itoa(svcUID)
	statusWait("status to show the fixed name served", func(o string) bool { return strings.Contains(o, wantServes) })

	// From now on the kernel is played as a real one is seen to write a
	// connection that waits to be accepted: its other end has no owner (0)
	// in the first three readings of the tables, its service's after.
	// Proves SPEC §6: a map succeeds though the service accepts blue's connection only after blue's first readings of the tables, and the owners' pass keeps the mapping.
	k.unaccepted.Store(3)
	blueRun("map", wnRandA, strconv.Itoa(port))
	wantMaps := "portal private: maps " + wnRandA + ": port " + strconv.Itoa(port) + ", owner svc (" + strconv.Itoa(svcUID) + ")"
	out = statusWait("status to show the mapped name", func(o string) bool { return strings.Contains(o, wantMaps) })
	if hasLine(out, "maps", wnRandB) != "" {
		t.Errorf("status shows an unmapped random name as mapped:\n%s", out)
	}

	// The registry keeps a report only when it is made in a later second than
	// the one it holds, so the unmap's report must be made in a later second
	// than the map's.
	w.skip(2 * time.Second)
	blueRun("unmap", wnRandA)
	out = statusWait("status to drop the unmapped name", func(o string) bool { return hasLine(o, "maps", wnRandA) == "" })
	if !strings.Contains(out, wantServes) {
		t.Errorf("status lost the fixed name after the unmap:\n%s", out)
	}
}
