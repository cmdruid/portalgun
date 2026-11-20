package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// offsetClock is the admin's clock: the machine's running clock, which the
// test skips for admin and blue alike, plus an offset the test sets to put
// the admin's clock wrong on its own.
type offsetClock struct {
	base *testutil.RunningClock
	off  atomic.Int64 // nanoseconds
}

func (c *offsetClock) Now() time.Time         { return c.base.Now().Add(time.Duration(c.off.Load())) }
func (c *offsetClock) Elapsed() time.Duration { return c.base.Elapsed() }

var _ clock.Clock = (*offsetClock)(nil)

// pushDirect is the admin's transport with no SSH: a push goes straight to the
// world's red, which answers as the service does.
type pushDirect struct {
	red    *red.Red
	clock  clock.Clock
	pushes atomic.Int64
}

// Push plays a red that accepts whatever it is given: it ignores what the
// push names as the statement it replaces (expect), which the service, not
// red.Load, compares with what it holds. Its answer to a refused file says
// red holds none: this red keeps no statement of its own.
func (p *pushDirect) Push(_ context.Context, _, _ string, file []byte) ([]byte, error) {
	p.pushes.Add(1)
	pushed, err := p.red.Load(file)
	a := push.NewAnswer(file, pushed, err, "")
	return a.Marshal()
}

func (p *pushDirect) Status(context.Context, string) ([]byte, error) {
	st := push.Status{Format: push.StatusFormat, Time: max(p.clock.Now().Unix(), 1), Portals: []push.PortalStatus{}}
	for _, n := range p.red.Notes() {
		last := int64(0)
		if !n.LastConnected.IsZero() {
			last = max(n.LastConnected.Unix(), 1)
		}
		ps := push.PortalStatus{PortalKey: n.Key.String(), Connected: n.Connected, LastConnected: last, Displaced: n.Displaced}
		if len(n.Report) > 0 {
			ps.Report = n.Report
		}
		st.Portals = append(st.Portals, ps)
	}
	return push.FitStatus(&st)
}

// Proves SPEC §4: a grant re-signed weekly is accepted each week by a running
// portal, a grant not renewed lapses, and an admin clock set back signs nothing.
func TestWeeksEndToEnd(t *testing.T) {
	const (
		name = "weeks.example.test"
		day  = 24 * time.Hour
	)
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })

	clk := testutil.NewRunningClock()
	adminClk := &offsetClock{base: clk}
	skip := func(d time.Duration) { clk.Skip(d) }
	simNow := func() int64 { return clk.Now().Unix() }

	tmp := t.TempDir()
	service := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(service.Close)
	port := strconv.Itoa(service.Listener.Addr().(*net.TCPAddr).Port)

	dns := &records{}
	far := &pushDirect{clock: clk}
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: adminClk, Resolver: dns, Transport: far}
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

	// The admin's key comes from the line `gateway add` prints for the public host.
	out := must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
	adminKey, err := signed.ParsePublicKey(signed.ECDSAP256, field(t, out, "--admin-key"))
	if err != nil {
		t.Fatal(err)
	}

	// Red, with its own tunnel key, and blue, with short report timers.
	_, redPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	redSigner, err := signed.Ed25519Signer(redPriv)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := mustName(t, "tunnel.example.test")
	// Blue reports every 100 ms here, so red's one second between reports
	// is shortened to match.
	if far.red, err = red.New(red.Config{TunnelName: tunnel, AdminKey: adminKey, Key: redPriv, Clock: clk, ReportGap: time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", tlsPort))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := state.Open(filepath.Join(tmp, "blue"))
	if err != nil {
		t.Fatal(err)
	}
	keys := setUpBlue(t, dir, adminKey)
	b, err := blue.New(blue.Config{
		State: dir, TunnelAddr: ln.Addr().String(), TunnelName: tunnel, AdminKey: adminKey, Clock: clk,
		Authority: blue.Authority{DirectoryURL: frontURL(), Roots: authority.APIRoots, Profile: "shortlived"},
		// The service is on a port, as the world's are (phase P, D-1).
		AllowPorts:  true,
		ReportSoon:  100 * time.Millisecond,
		ReportEvery: 300 * time.Millisecond,
		// Confined (phase P, D-14). This world's red serves no port 80, and
		// the weeks are about grants: no certificate is obtained.
		SendProbe: confinedProbe,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Registered by commands.
	must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", redSigner.Public().String())
	pair, err := (&pairing.Pair{Format: pairing.PairFormat, PortalKey: keys.Portal.String(), CertificateKey: keys.CertificateKeyFingerprint,
		Authority: "ca.example.test", Account: "https://ca.example.test/acct/1", AllowPorts: true, HostConfines: true}).Encode()
	if err != nil {
		t.Fatal(err)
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
	out = must(0, "open", "--name", "weeks", "private", port, "--open")
	var caaValue string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, name+". CAA 0 issue ") {
			caaValue = strings.Trim(strings.TrimPrefix(line, name+". CAA 0 issue "), `"`)
		}
	}
	if caaValue == "" {
		t.Fatalf("open printed no CAA record:\n%s", out)
	}
	dns.publish(name, caaValue)
	must(0, "verify", name)
	// Red's Serve refuses to start with no file loaded, so both start now, with the grant in it.
	running.Add(1)
	go func() { defer running.Done(); _ = far.red.Serve(ctx, ln) }()
	running.Add(1)
	go func() { defer running.Done(); _ = b.Run(ctx) }()

	// reported opens the newest report red holds for the portal.
	reported := func() *grant.Report {
		for _, n := range far.red.Notes() {
			if n.Key != keys.Portal || len(n.Report) == 0 {
				continue
			}
			payload, err := signed.Open(signed.Report, n.Report, keys.Portal, grant.MaxReport)
			if err != nil {
				return nil
			}
			rep, err := grant.ParseReport(payload)
			if err != nil {
				return nil
			}
			return rep
		}
		return nil
	}
	grantFindings := []string{"has not taken its newest grant", "holds a grant the registry never issued", "its grant is past half its life"}
	// checkAfterReport waits for a report of what blue holds now, made at or
	// after the present time, and returns what `check` says then.
	checkAfterReport := func(serial int64) string {
		t.Helper()
		since := simNow()
		var out string
		testutil.Eventually(t, 30*time.Second, "red to relay a fresh report of the portal's grant", func() bool {
			rep := reported()
			if rep == nil || rep.Time < since || rep.Grant == nil || rep.Grant.Serial != serial {
				return false
			}
			_, out = portalgun("check")
			return true
		})
		return out
	}
	acceptedAbove := func(prev int64) int64 {
		t.Helper()
		var s int64
		testutil.Eventually(t, 30*time.Second, "blue to accept a newer grant", func() bool {
			s = b.Status().Grant.Serial
			return s > prev
		})
		return s
	}

	var serial int64
	// Proves SPEC §4: a grant signed after `verify` reaches the portal through red.
	testutil.Eventually(t, 60*time.Second, "blue to hold its first grant", func() bool {
		serial = b.Status().Grant.Serial
		return serial != 0
	})

	for week := 1; week <= 6; week++ {
		skip(7 * day)
		// Proves SPEC §4: a grant re-signed weekly is accepted each week by a running portal.
		must(0, "push")
		next := acceptedAbove(serial)

		// Proves SPEC §4: serial numbers only rise, and a grant expires thirty days after its signing.
		if next <= serial {
			t.Fatalf("week %d: serial %d after %d", week, next, serial)
		}
		serial = next
		testutil.Eventually(t, 10*time.Second, "blue to show the grant in force", func() bool {
			g := b.Overview().Grant
			return g != nil && g.Serial == serial
		})
		g := b.Overview().Grant
		if g.Expires-g.Signed != 30*24*3600 {
			t.Fatalf("week %d: grant lives %d seconds, want thirty days", week, g.Expires-g.Signed)
		}
		if d := simNow() - g.Signed; d < 0 || d > 60 {
			t.Fatalf("week %d: grant signed %d seconds before now", week, d)
		}

		// Proves SPEC §4: `check` finds no fault with the grant of a machine that takes each push.
		checked := checkAfterReport(serial)
		for _, f := range grantFindings {
			if strings.Contains(checked, f) {
				t.Fatalf("week %d: check says %q:\n%s", week, f, checked)
			}
		}
	}

	// Proves SPEC §4: `check` fails loudly when a machine holds a grant past half its life.
	skip(16 * day)
	if checked := checkAfterReport(serial); !strings.Contains(checked, "its grant is past half its life") {
		t.Fatalf("after sixteen days without a push, check says:\n%s", checked)
	}

	// Proves SPEC §4: when its grant expires, a blue portal serves nothing.
	skip(15 * day)
	testutil.Eventually(t, 20*time.Second, "blue to stop serving an expired grant", func() bool {
		return len(b.Serving()) == 0 && b.Overview().Grant == nil
	})

	// Proves SPEC §4: a later grant brings the portal back into force.
	must(0, "push")
	serial = acceptedAbove(serial)
	testutil.Eventually(t, 20*time.Second, "blue to hold a grant in force again", func() bool {
		g := b.Overview().Grant
		return g != nil && g.Serial == serial
	})

	// Proves SPEC §4: an admin clock earlier than the newest signing time on record signs nothing.
	adminClk.off.Store(int64(-2 * day))
	before := far.pushes.Load()
	out = must(1, "push")
	if !strings.Contains(out, "the clock is earlier than the newest signing time on record") {
		t.Fatalf("push with the clock set back said:\n%s", out)
	}
	if far.pushes.Load() != before {
		t.Fatal("a push with the clock set back reached red")
	}
	tick := time.NewTicker(50 * time.Millisecond)
	for i := 0; i < 10; i++ {
		<-tick.C
		if got := b.Status().Grant.Serial; got != serial {
			t.Fatalf("blue's serial moved from %d to %d", serial, got)
		}
	}
	tick.Stop()
	adminClk.off.Store(0)
	must(0, "push")
	acceptedAbove(serial)
}
