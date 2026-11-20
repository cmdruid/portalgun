package e2e

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/bluecmd"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/redcmd"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// The way every world reaches the test authority ("Proposed for phase P",
// D-12): a machine's run sends each of its requests through its gateway's
// CONNECT relay on red's port 80, by the gateway's address, and the relay,
// given the test hook that admits loopback and the front's port, carries it
// to the shared authority's front. The front tells the connections the
// relay made from any other (testutil.AuthorityFront).

// frontURL is the shared authority's directory through its front, as
// machines are set up with it: "https://localhost:<port>/dir".
func frontURL() string { return front.DirectoryURL }

// knownTestAuthority is the admin's table of known authorities in a test
// world (admin.Env.KnownAuthority): the front's host, beside none else.
func knownTestAuthority(host string) bool { return host == testutil.FrontHost }

// confinedProbe is the start-up self-test's send in a unit that confines
// the network (D-14): refused, and no packet sent.
func confinedProbe(netip.AddrPort) error { return syscall.EPERM }

// unconfinedProbe is the same send on a host that does not confine it.
func unconfinedProbe(netip.AddrPort) error { return nil }

// relayHooks are one world's test hooks for its gateway's relay and its
// machines, and the checks made of them when the test ends: the relay
// carried at least one connection to the authority (unless the world
// expects no certificate), and no connection reached the authority by any
// other way while the world ran, and no machine dialled anything but its
// gateway.
type relayHooks struct {
	t *testing.T
	// httpAddr is red's port 80 on loopback ("--listen-http"), and
	// httpPort its port, blue's RelayPort.
	httpAddr string
	httpPort uint16
	// extra are further authority ports the relay carries (a second
	// authority), beside the shared front's.
	extra []uint16
	start testutil.FrontCounts

	mu     sync.Mutex
	noCert bool
	dialed []string // what a machine dialled other than its gateway
	// off makes serveRed answer port 80 with refuseRelay in place of red's
	// relay; attempts are the times of the connections refused so.
	off      bool
	attempts []time.Time
}

// newRelayHooks makes a world's hooks, with red's port 80 on a free
// loopback port, and registers their checks for the end of the test.
func newRelayHooks(t *testing.T) *relayHooks {
	t.Helper()
	port, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	h := &relayHooks{t: t, httpAddr: "127.0.0.1:" + strconv.Itoa(port), httpPort: uint16(port), start: front.Counts()}
	t.Cleanup(h.check)
	return h
}

// expectNoCertificate says the world obtains no certificate, so that the
// relay need not have carried anything.
func (h *relayHooks) expectNoCertificate() {
	h.mu.Lock()
	h.noCert = true
	h.mu.Unlock()
}

// check is run when the test ends, after the world's programs stopped.
func (h *relayHooks) check() {
	if h.t.Failed() {
		return
	}
	c := front.Counts()
	h.mu.Lock()
	defer h.mu.Unlock()
	if n := c.Unrelayed - h.start.Unrelayed; n != 0 {
		h.t.Errorf("%d connections reached the authority other than through the gateway's relay", n)
	}
	if !h.noCert && c.Relayed == h.start.Relayed {
		h.t.Errorf("the gateway's relay carried no connection to the authority")
	}
	if len(h.dialed) != 0 {
		h.t.Errorf("a machine dialled %q, not its gateway", h.dialed)
	}
	h.t.Logf("relay connections to the authority in this test: %d", c.Relayed-h.start.Relayed)
}

// relayed is how many connections the relay has carried to the authority
// since the world began.
func (h *relayHooks) relayed() int { return front.Counts().Relayed - h.start.Relayed }

// relayTest is red's relay hook: loopback admitted for the front, and the
// front's port (and any further authority's) as the one port relayed.
func (h *relayHooks) relayTest() *red.RelayTest {
	return &red.RelayTest{Admit: front.Admit, Port: front.Port, Ports: h.extra}
}

// redOptions are redcmd's options for the world's red.
func (h *relayHooks) redOptions() redcmd.Options { return redcmd.Options{RelayTest: h.relayTest()} }

// blueOptions adds to o what a machine needs to reach the authority
// through the relay, confined: the relay's port, the front's ports, the
// confined self-test, and a tunnel dialer that records any address but the
// gateway's.
func (h *relayHooks) blueOptions(o bluecmd.Options) bluecmd.Options {
	o.RelayPort = h.httpPort
	o.RelayTestPorts = append([]uint16{front.Port}, h.extra...)
	if o.SendProbe == nil {
		o.SendProbe = confinedProbe
	}
	o.Dial = h.dial
	return o
}

// dial is a machine's tunnel dialer: the gateway's address and nothing
// else.
func (h *relayHooks) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if addr != redAddr() {
		h.mu.Lock()
		h.dialed = append(h.dialed, addr)
		h.mu.Unlock()
		return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.EPERM}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// setUp runs fn, a machine's setup, which reaches the authority from the
// machine's own address, not through the relay (D-13).
func (h *relayHooks) setUp(fn func()) { front.Direct(fn) }

// serveRed serves r on ln and its port 80, with its relay, on the world's
// port 80 address, until ctx ends; the channel gets Serve's result once
// both have ended.
func (h *relayHooks) serveRed(ctx context.Context, r *red.Red, ln net.Listener) chan error {
	h.t.Helper()
	h.mu.Lock()
	off := h.off
	h.mu.Unlock()
	if off {
		stop := h.refuseRelay()
		done := make(chan error, 1)
		go func() {
			err := r.Serve(ctx, ln)
			stop()
			done <- err
		}()
		return done
	}
	httpLn, err := net.Listen("tcp", h.httpAddr)
	if err != nil {
		h.t.Fatal(err)
	}
	zone := mustName(h.t, "example.test")
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithCancel(ctx)
		httpDone := make(chan error, 1)
		go func() { httpDone <- red.ServeRedirect(ctx, httpLn, red.RedirectConfig{Zone: zone, Relay: r}) }()
		err := r.Serve(ctx, ln)
		cancel()
		<-httpDone
		done <- err
	}()
	return done
}

// refuseRelay listens on the world's port 80 and closes every connection
// at once, recording when it came: a relay that carries nothing. It
// returns the function that stops it.
func (h *relayHooks) refuseRelay() (stop func()) {
	h.t.Helper()
	ln, err := net.Listen("tcp", h.httpAddr)
	if err != nil {
		h.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.mu.Lock()
			h.attempts = append(h.attempts, time.Now())
			h.mu.Unlock()
			_ = c.Close()
		}
	}()
	return func() { _ = ln.Close(); <-done }
}

// attemptGroups returns the start of each group of refused connections,
// a group being those less than gap after the one before: one attempt of
// the certificate library sends a few requests at once.
func (h *relayHooks) attemptGroups(gap time.Duration) []time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []time.Time
	for i, at := range h.attempts {
		if i == 0 || at.Sub(h.attempts[i-1]) >= gap {
			out = append(out, at)
		}
	}
	return out
}

// blueConfig adds to cfg what a machine made with blue.New needs to reach
// the authority through the relay, confined: as blueOptions.
func (h *relayHooks) blueConfig(cfg *blue.Config) {
	cfg.Relay = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), h.httpPort)
	cfg.RelayTestPorts = append([]uint16{front.Port}, h.extra...)
	if cfg.SendProbe == nil {
		cfg.SendProbe = confinedProbe
	}
	cfg.DialContext = h.dial
}

// testAuthorities are the authorities of a grant a test signs itself: the
// front's host.
func testAuthorities() []string { return []string{testutil.FrontHost} }
