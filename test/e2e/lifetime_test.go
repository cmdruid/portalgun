package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
	"github.com/cmdruid/portalgun/internal/tunnel"
	"golang.org/x/net/websocket"
)

const (
	quickMin = 5 * time.Millisecond
	quickMax = 100 * time.Millisecond
)

// alarms records the lines blue's alarm program is called with.
type alarms struct {
	mu    sync.Mutex
	lines []string
}

func (a *alarms) record(_ context.Context, line string) {
	a.mu.Lock()
	a.lines = append(a.lines, line)
	a.mu.Unlock()
}

func (a *alarms) count(kind string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, l := range a.lines {
		if strings.Contains(l, "alarm: "+kind) {
			n++
		}
	}
	return n
}

// quick makes blue reconnect within milliseconds and report the alarm to a.
func quick(a *alarms) func(*blue.Config) {
	return func(c *blue.Config) {
		c.ReconnectMin, c.ReconnectMax = quickMin, quickMax
		c.DisplacedRun = 3
		if a != nil {
			c.Alarm = a.record
		}
	}
}

// echoWS serves /ws as an echo and closes ended when the service's side of a
// WebSocket ends.
func echoWS(ended chan struct{}) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/ws", websocket.Handler(func(c *websocket.Conn) {
		defer close(ended)
		for {
			var m string
			if websocket.Message.Receive(c, &m) != nil {
				return
			}
			if websocket.Message.Send(c, "echo:"+m) != nil {
				return
			}
		}
	}))
	return mux
}

// openWS opens a WebSocket for the world's name and checks one echo.
func (w *world) openWS() *websocket.Conn {
	w.t.Helper()
	conn, err := w.dialTLS(w.name)
	if err != nil {
		w.t.Fatal(err)
	}
	cfg, err := websocket.NewConfig("wss://"+w.name+"/ws", "https://"+w.name)
	if err != nil {
		w.t.Fatal(err)
	}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { ws.Close() })
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	var got string
	if err := websocket.Message.Send(ws, "hi"); err != nil {
		w.t.Fatal(err)
	}
	if err := websocket.Message.Receive(ws, &got); err != nil || got != "echo:hi" {
		w.t.Fatalf("echo: %q, %v", got, err)
	}
	return ws
}

// readEnds checks that a read on ws fails within d.
func readEnds(t *testing.T, ws *websocket.Conn, d time.Duration, what string) {
	t.Helper()
	res := make(chan error, 1)
	go func() {
		var m string
		res <- websocket.Message.Receive(ws, &m)
	}()
	select {
	case err := <-res:
		if err == nil {
			t.Fatalf("%s: a read returned a message", what)
		}
	case <-time.After(d):
		t.Fatalf("%s: the WebSocket client's read did not fail within %v", what, d)
	}
}

func waitClosed(t *testing.T, ch <-chan struct{}, d time.Duration, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(d):
		t.Fatalf("%s: not within %v", what, d)
	}
}

func (w *world) notRun() {
	w.t.Helper()
	select {
	case <-w.blueEnded:
		w.t.Fatal("blue's Run returned before it was cancelled")
	default:
	}
}

// serial returns the serial number of the certificate red passes for the name.
func (w *world) serial(client *http.Client) string {
	w.t.Helper()
	client.CloseIdleConnections()
	resp, err := client.Get("https://" + w.name + "/")
	if err != nil {
		w.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.TLS.PeerCertificates[0].SerialNumber.String()
}

// Proves SPEC §10: blue reconnects after its tunnel ends, and serves again without a new certificate.
func TestRedGoesAwayAndComesBack(t *testing.T) {
	w := startWorld(t, "again.example.test", withBlueConfig(quick(nil)))
	w.ready()
	client := w.browser()
	defer client.CloseIdleConnections()
	before := w.serial(client)

	w.stopRed()
	if got := w.get(client); got != 0 {
		t.Fatalf("with red stopped the name answers %d", got)
	}
	testutil.Eventually(t, 20*time.Second, "blue to see its tunnel down", func() bool { return !w.blue.Overview().TunnelUp })
	w.notRun()
	if !slices.Contains(w.blue.Serving(), mustName(t, w.name)) {
		t.Error("blue stopped listing the name while red was away")
	}

	w.startRed()
	testutil.Eventually(t, 30*time.Second, "the tunnel to be up again and the name to answer", func() bool {
		return w.blue.Overview().TunnelUp && w.red.Connected(w.keys.Portal) && w.get(client) == 200
	})
	w.notRun()
	if after := w.serial(client); after != before {
		t.Errorf("certificate serial %s after, %s before: a new certificate was made", after, before)
	}
}

// Proves SPEC §10: a dead tunnel is cleaned up at once: the WebSocket through it ends at the browser and at the service.
func TestDeadTunnelClosesWebSocket(t *testing.T) {
	ended := make(chan struct{})
	w := startWorld(t, "gone-tunnel.example.test", withHandler(echoWS(ended)), withBlueConfig(quick(nil)))
	w.ready()
	ws := w.openWS()

	w.stopRed()
	readEnds(t, ws, 5*time.Second, "red stopped")
	waitClosed(t, ended, 5*time.Second, "the service's side of the WebSocket to end")
}

// copyDir copies a state directory, so that a second portal has the same keys.
func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(to, 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §5, §10: a second tunnel from the same key displaces the first; the displaced blue counts it, and blues that displace each other raise the alarm without either giving up.
func TestDisplacement(t *testing.T) {
	first, second := &alarms{}, &alarms{}
	w := startWorld(t, "twin.example.test", withBlueConfig(quick(first)))
	w.ready()
	client := w.browser()
	defer client.CloseIdleConnections()
	if got := w.get(client); got != 200 {
		t.Fatalf("before the twin: %d", got)
	}

	dst := filepath.Join(t.TempDir(), "copy")
	copyDir(t, w.blueDir.Path(), dst)
	dir, err := state.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	cfg := w.blueConfig(dir)
	quick(second)(&cfg)
	b2, err := blue.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ended := make(chan struct{})
	go func() { err := b2.Run(ctx); close(ended); done <- err }()
	var stopped bool
	stop := func() error {
		cancel()
		if stopped {
			return nil
		}
		stopped = true
		return <-done
	}
	t.Cleanup(func() { _ = stop() })

	testutil.Eventually(t, 30*time.Second, "red to hold a tunnel and the first blue to count a displacement", func() bool {
		return w.red.Connected(w.keys.Portal) && w.blue.Status().Displacements >= 1
	})
	// Proves SPEC §5: displaced blues keep trying, so two of them take turns, and the alarm is raised.
	testutil.Eventually(t, 60*time.Second, "an alarm of kind displaced and three displacements in red's notes", func() bool {
		n, ok := w.red.Note(w.keys.Portal)
		return ok && n.Displaced >= 3 && first.count("displaced")+second.count("displaced") >= 1
	})
	w.notRun()
	select {
	case <-ended:
		t.Fatal("the second blue's Run returned before it was cancelled")
	default:
	}

	if err := stop(); err != nil {
		t.Fatalf("the second blue's Run: %v", err)
	}
	testutil.Eventually(t, 30*time.Second, "the first blue to hold a tunnel and the name to answer", func() bool {
		return w.blue.Overview().TunnelUp && w.red.Connected(w.keys.Portal) && w.get(client) == 200
	})
	w.notRun()
}

// Proves SPEC §10: when a grant removes a name, red refuses new connections for it and closes existing ones, and blue closes its end and stops serving.
func TestRemovedNameIsClosedAtBothEnds(t *testing.T) {
	ended := make(chan struct{})
	w := startWorld(t, "removed.example.test", withHandler(echoWS(ended)))
	w.ready()
	ws := w.openWS()

	now := w.adminNow()
	w.push(w.grantEmpty(w.blue.Status().Grant.Serial+1, now, now+30*24*3600))

	readEnds(t, ws, 5*time.Second, "grant without the name")
	waitClosed(t, ended, 5*time.Second, "the service's side of the WebSocket to end")
	expectNothing(t, rawHello(t, w.name))
	testutil.Eventually(t, 10*time.Second, "blue to stop serving the name", func() bool {
		return !slices.Contains(w.blue.Serving(), mustName(t, w.name))
	})
}

// Proves SPEC §5, §10: a hostile red that says "displaced" on every tunnel costs blue the longest delay and nothing more; it keeps trying, raises its alarm at most a few times, and holds a tunnel as soon as red behaves.
func TestHostileRedCannotSwitchPortalOff(t *testing.T) {
	adminPEM, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signed.ECDSASignerFromPEM(adminPEM)
	if err != nil {
		t.Fatal(err)
	}
	_, redKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := tunnel.NewIdentity(redKey)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := state.Open(filepath.Join(t.TempDir(), "blue"))
	if err != nil {
		t.Fatal(err)
	}
	keys := setUpBlue(t, dir, signer.Public())
	now := time.Now().Unix()
	st := &grant.Statement{Format: grant.Format, Tunnel: tunnelName, TunnelKey: id.Public().String(),
		Serial: now, Signed: now, Expires: now + 30*24*3600}
	stp, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	statement, err := signed.Seal(signed.Statement, stp, signer)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var behave atomic.Bool
	tunnels := make(chan *tunnel.Red, 1000)
	ended := make(chan time.Time, 1000) // when the fake red closed a tunnel
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := tunnel.Accept(ctx, c, id, statement, func(k signed.PublicKey) bool { return k == keys.Portal },
					tunnel.Config{HandshakeTimeout: 5 * time.Second})
				if err != nil {
					return
				}
				if behave.Load() {
					tunnels <- r
					<-ctx.Done()
					r.Close()
					return
				}
				_ = r.Send(ctx, tunnel.Message{Type: tunnel.TypeDisplaced})
				select {
				case <-r.Done():
				case <-time.After(time.Second):
				}
				r.Close()
				ended <- time.Now()
			}()
		}
	}()

	var dialsMu sync.Mutex
	var dials []time.Time
	al := &alarms{}
	const reconnectMax = 20 * time.Millisecond
	b, err := blue.New(blue.Config{
		State: dir, TunnelAddr: ln.Addr().String(), TunnelName: mustName(t, tunnelName), AdminKey: signer.Public(),
		Authority: blue.Authority{DirectoryURL: frontURL(), Roots: authority.APIRoots, Profile: "shortlived"},
		// The services are on ports, as the world's are (phase P, D-1).
		AllowPorts: true,
		// A unit that confines the network (phase P, D-14); this red holds
		// no relay, and no certificate is asked for.
		SendProbe: confinedProbe,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialsMu.Lock()
			dials = append(dials, time.Now())
			dialsMu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
		ReconnectMin: time.Millisecond, ReconnectMax: reconnectMax, DisplacedRun: 3, Alarm: al.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	runDone := make(chan error, 1)
	runEnded := make(chan struct{})
	go func() { err := b.Run(ctx); close(runEnded); runDone <- err }()
	t.Cleanup(func() {
		cancel()
		ln.Close()
		wg.Wait()
		if err := <-runDone; err != nil {
			t.Errorf("Run: %v", err)
		}
	})

	const rounds = 12
	var closes []time.Time
	for len(closes) < rounds {
		select {
		case at := <-ended:
			closes = append(closes, at)
		case <-time.After(30 * time.Second):
			t.Fatalf("blue came back only %d times", len(closes))
		}
	}
	// Each wait, from the fake red's close to blue's next dial, is at most
	// ReconnectMax and scheduling slack.
	dialsMu.Lock()
	for _, at := range closes[:rounds-1] {
		i := slices.IndexFunc(dials, func(d time.Time) bool { return d.After(at) })
		if i < 0 {
			t.Fatal("no dial after a close")
		}
		if gap := dials[i].Sub(at); gap > reconnectMax+250*time.Millisecond {
			t.Errorf("blue waited %v, more than ReconnectMax", gap)
		}
	}
	dialsMu.Unlock()
	select {
	case <-runEnded:
		t.Fatal("Run returned")
	default:
	}
	if got := b.Status().Displacements; got < rounds-1 {
		t.Errorf("%d displacements counted after %d rounds", got, rounds)
	}
	// Proves SPEC §10: the alarm's own rate limit keeps it from sounding on every round.
	if n := al.count("displaced"); n < 1 || n > 3 {
		t.Errorf("the displaced alarm sounded %d times in %d rounds; want 1 to 3", n, rounds)
	}

	behave.Store(true)
	var held *tunnel.Red
	select {
	case held = <-tunnels:
	case <-time.After(30 * time.Second):
		t.Fatal("blue did not come back once red behaved")
	}
	testutil.Eventually(t, 10*time.Second, "blue to show its tunnel up", func() bool { return b.Overview().TunnelUp })
	select {
	case <-held.Done():
		t.Fatal("blue dropped a tunnel red held open")
	case <-time.After(500 * time.Millisecond):
	}
	select {
	case <-runEnded:
		t.Fatal("Run returned")
	default:
	}
}
