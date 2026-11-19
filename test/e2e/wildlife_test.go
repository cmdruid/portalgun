package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// wire is blue's way to red as a test holds it: each connection blue makes
// to red goes through it, so that the test can end the one up, hold the next
// back, and cut what red says to blue without ending anything.
type wire struct {
	mu    sync.Mutex
	cur   *wireConn
	gate  chan struct{} // while non-nil, a new connection waits for it to close
	dials atomic.Int32
}

type wireConn struct {
	net.Conn
	hole   atomic.Bool // what red says is no longer passed on
	closed chan struct{}
	once   sync.Once
}

func (c *wireConn) Read(b []byte) (int, error) {
	for {
		if c.hole.Load() {
			<-c.closed
			return 0, net.ErrClosed
		}
		n, err := c.Conn.Read(b)
		if c.hole.Load() {
			continue // what was just read is dropped
		}
		return n, err
	}
}

func (c *wireConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func (x *wire) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	x.mu.Lock()
	g := x.gate
	x.mu.Unlock()
	if g != nil {
		select {
		case <-g:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	wc := &wireConn{Conn: c, closed: make(chan struct{})}
	x.mu.Lock()
	x.cur = wc
	x.mu.Unlock()
	x.dials.Add(1)
	return wc, nil
}

func (x *wire) current() *wireConn {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.cur
}

// holdNext makes the next connection wait until release is called.
func (x *wire) holdNext() {
	x.mu.Lock()
	x.gate = make(chan struct{})
	x.mu.Unlock()
}

func (x *wire) release() {
	x.mu.Lock()
	if x.gate != nil {
		close(x.gate)
		x.gate = nil
	}
	x.mu.Unlock()
}

// hookLog is blue's log for lg that also tells a hook of each record and its
// attributes, as the record is made, in the goroutine that made it.
type hookLog struct {
	*blueLog
	on func(msg string, attrs map[string]any)
}

func (h *hookLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *hookLog) WithGroup(string) slog.Handler      { return h }
func (h *hookLog) Handle(ctx context.Context, r slog.Record) error {
	err := h.blueLog.Handle(ctx, r)
	attrs := map[string]any{}
	r.Attrs(func(a slog.Attr) bool { attrs[a.Key] = a.Value.Any(); return true })
	h.on(r.Message, attrs)
	return err
}

// startQuietWorld is startWildcardWorld for a test that watches the library:
// the wildcard's grant is pushed only once the static name has its
// certificate, so that no order but the wildcard's is under way.
func startQuietWorld(t *testing.T, static, label, fixed string, lg *blueLog, blueCfg func(*blue.Config)) *world {
	t.Helper()
	port, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	dnsAddr := fmt.Sprintf("127.0.0.1:%d", port)
	t.Cleanup(resolver.ForwardTXT("_acme-challenge."+label+".example.test", dnsAddr))
	w := startWorld(t, static,
		withRedConfig(func(c *red.Config) { c.DNSAddr = dnsAddr }),
		withBlueConfig(func(c *blue.Config) {
			c.Log = slog.New(lg)
			blueCfg(c)
		}))
	lg.red.Store(w.red)
	w.ready()
	now := w.adminNow()
	w.push(w.wildcardGrant(now+1, now, now+30*24*3600, label, fixed))
	testutil.Eventually(t, 10*time.Second, "red's DNS listener open on its address", func() bool { return w.red.DNSAddr() == dnsAddr })
	return w
}

// redReport returns the newest report red holds for the world's portal.
func (w *world) redReport() []byte {
	for _, n := range w.red.Notes() {
		if n.Key == w.keys.Portal {
			return n.Report
		}
	}
	return nil
}

// wildCert returns the wildcard's certificate as the newest report red holds
// for the portal tells it.
func (w *world) wildCert() (c grant.Certificate, ok bool) {
	payload, err := signed.Open(signed.Report, w.redReport(), w.keys.Portal, grant.MaxReport)
	if err != nil {
		return c, false
	}
	rep, err := grant.ParseReport(payload)
	if err != nil {
		return c, false
	}
	for _, cc := range rep.Certificates {
		if cc.Wildcard {
			return cc, true
		}
	}
	return c, false
}

// reconnect ends blue's tunnel and waits until blue has a new one up and has
// sent the report it makes on it: its tunnel-up work is done by then, the
// restart of its failing certificates among it.
func (w *world) reconnect(x *wire, lg *blueLog) {
	w.t.Helper()
	dials, reports := x.dials.Load(), len(lg.records("report sent"))
	x.current().Close()
	testutil.Eventually(w.t, 30*time.Second, "blue's tunnel up again and a report sent on it", func() bool {
		return x.dials.Load() > dials && w.blue.Overview().TunnelUp && w.red.Connected(w.keys.Portal) && len(lg.records("report sent")) > reports
	})
}

// authorityOrders is how many validations the authority has made for the
// wildcard under base since logStart.
func authorityOrders(logStart int, base string) int {
	return len(validationAccounts(authority.Log()[logStart:], base)[base])
}

// txtAnswers puts a TXT question for name to red's DNS address and returns
// the answers' count.
func txtAnswers(t *testing.T, addr, name string) int {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	in, _, err := (&dns.Client{Net: "tcp", Timeout: 5 * time.Second}).Exchange(q, addr)
	if err != nil {
		t.Fatal(err)
	}
	return len(in.Answer)
}

// Proves SPEC §5: when a wildcard's order fails, blue retries as it does for a static name and does not hammer the authority: each attempt is one order, counted once; a tunnel coming up starts the delays again (once), and a second one within fifteen minutes does not, so that a tunnel that comes and goes cannot multiply the attempts.
func TestWildcardBackoffEndToEnd(t *testing.T) {
	const (
		static = "pace.example.test"
		label  = "bo"
		base   = label + ".example.test"
		fixed  = "web." + base
	)
	logStart := len(authority.Log())
	// The authority's question goes to a port where nothing listens.
	dead, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	lg, x := &blueLog{}, &wire{}
	w, _ := startWildcardWorld(t, static, label, fixed, fmt.Sprintf("127.0.0.1:%d", dead), lg, func(c *blue.Config) {
		c.DialContext = x.dial
		c.ReconnectMin, c.ReconnectMax = 5*time.Millisecond, 100*time.Millisecond
		c.ReportSoon = 100 * time.Millisecond
	})
	defer func() {
		if t.Failed() {
			t.Logf("authority log:\n%s", authority.Log()[logStart:])
		}
	}()
	failures := func() int {
		if o := w.blue.Overview(); o.Wildcard != nil {
			return o.Wildcard.Failures
		}
		return 0
	}
	sent := func() int { return len(lg.records("challenge sent to red")) }
	// The wildcard's restarts only. The static name's first order may still
	// be under way when this test begins; if a tunnel closes under its
	// validation it fails, and the next tunnel to come up restarts it, as
	// the rule says.
	restarts := func() int {
		n := 0
		for _, r := range lg.records("certificate attempts started again") {
			if r.name == "*."+base {
				n++
			}
		}
		return n
	}

	testutil.Eventually(t, 60*time.Second, "the first attempt failed", func() bool { return failures() >= 1 })
	// Each attempt is one order: one value handed over, one validation by
	// the authority, one failure counted.
	if f, s, o := failures(), sent(), authorityOrders(logStart, base); f != 1 || s != 1 || o != 1 {
		t.Fatalf("after the first attempt: %d failures, %d values sent, %d validations", f, s, o)
	}

	// A tunnel coming up starts the delays again: one more attempt, which
	// fails as well and is counted.
	w.reconnect(x, lg)
	testutil.Eventually(t, 60*time.Second, "the second attempt failed", func() bool { return failures() >= 2 })
	if f, s, o, r := failures(), sent(), authorityOrders(logStart, base), restarts(); f != 2 || s != 2 || o != 2 || r != 1 {
		t.Fatalf("after the restart: %d failures, %d values sent, %d validations, %d restarts", f, s, o, r)
	}

	// Another tunnel within fifteen minutes does not: nothing more is
	// asked of the authority. (Red holds a report of what blue counted
	// first, so that the one the reconnection waits for is blue's report
	// on the new tunnel.)
	testutil.Eventually(t, 30*time.Second, "red to hold a report of two failures", func() bool {
		c, ok := w.wildCert()
		return ok && c.Failures == 2
	})
	w.reconnect(x, lg)
	if f, s, o, r := failures(), sent(), authorityOrders(logStart, base), restarts(); f != 2 || s != 2 || o != 2 || r != 1 {
		t.Fatalf("after a second tunnel: %d failures, %d values sent, %d validations, %d restarts", f, s, o, r)
	}
	// What the report says is what blue counted.
	o := w.blue.Overview()
	if o.Wildcard.LastError != "the challenge failed" {
		t.Errorf("wildcard state %+v", *o.Wildcard)
	}
}

// Proves SPEC §8 (plan step C6): if the tunnel drops after blue sent the challenge and before the validation, red forgets the value with the tunnel and never serves it again for the old one; on reconnection blue sends the value again, waits for red's confirmation again, and the same order succeeds, with no failed attempt; the value is withdrawn afterwards.
func TestWildcardReconnectBetweenHandOverAndValidation(t *testing.T) {
	const (
		static    = "rouse.example.test"
		label     = "wake"
		base      = label + ".example.test"
		fixed     = "web." + base
		challenge = "_acme-challenge." + base
	)
	logStart := len(authority.Log())
	lg, x := &blueLog{}, &wire{}
	killed := make(chan struct{})
	var first atomic.Bool
	var firstSerial atomic.Int64
	hook := func(c *blue.Config) {
		c.DialContext = x.dial
		c.ReconnectMin, c.ReconnectMax = 5*time.Millisecond, 100*time.Millisecond
		c.Log = slog.New(&hookLog{blueLog: lg, on: func(msg string, attrs map[string]any) {
			switch msg {
			case "grant accepted":
				// The first grant is the world's own; the wildcard's is the
				// next. From then on what red says to blue is not passed on,
				// so that red's confirmation of the first value cannot
				// reach blue before its tunnel is ended.
				serial, _ := attrs["serial"].(int64)
				if firstSerial.CompareAndSwap(0, serial) {
					return
				}
				if serial > firstSerial.Load() {
					x.current().hole.Store(true)
				}
			case "challenge sent to red":
				// The tunnel drops as the value has been handed over, and
				// blue's next connection is held back until the test has
				// looked at red.
				if first.CompareAndSwap(false, true) {
					x.holdNext()
					x.current().Close()
					close(killed)
				}
			}
		}})
	}
	w := startQuietWorld(t, static, label, fixed, lg, hook)
	defer func() {
		if t.Failed() {
			t.Logf("authority log:\n%s", authority.Log())
		}
	}()

	select {
	case <-killed:
	case <-time.After(60 * time.Second):
		t.Fatal("blue handed no value to red")
	}
	// Red forgets what its dropped tunnel held: nothing is served for the
	// challenge name while no tunnel is up.
	testutil.Eventually(t, 20*time.Second, "red to see the tunnel dropped", func() bool { return !w.red.Connected(w.keys.Portal) })
	if n := txtAnswers(t, w.red.DNSAddr(), challenge); n != 0 {
		t.Fatalf("red answers the challenge name with %d values after its tunnel closed", n)
	}
	x.release()

	// The order that was pending succeeds, on a value sent again.
	testutil.Eventually(t, 60*time.Second, "the wildcard's certificate", func() bool {
		o := w.blue.Overview()
		return o.Wildcard != nil && o.Wildcard.CertificateExpires != 0
	})
	if o := w.blue.Overview(); o.Wildcard.Failures != 0 || o.Wildcard.LastError != "" {
		t.Errorf("the order failed before it succeeded: %+v", *o.Wildcard)
	}
	if n := len(lg.records("challenge sent to red")); n < 2 {
		t.Errorf("the value was sent %d times; want it sent again", n)
	}
	// The same order: the library never saw the challenge fail, and the
	// authority was asked for the static name's order and this one only.
	if n := len(lg.records("certificate library reported a problem")); n != 0 {
		t.Errorf("the library reported %d problems: the order was not the one that was pending", n)
	}
	if n := strings.Count(authority.Log()[logStart:], "POST /order-plz"); n != 2 {
		t.Errorf("the authority took %d orders; want 2 (the static name's and the wildcard's)", n)
	}
	if n := len(lg.records("challenge confirmed by red")); n == 0 {
		t.Error("blue had no confirmation from red")
	}
	if c := w.red.DNSCounts(); c.Answered == 0 {
		t.Error("red answered no question of the authority")
	}
	// Withdrawn once the order is done.
	testutil.Eventually(t, 20*time.Second, "red to hold no value", func() bool { return txtAnswers(t, w.red.DNSAddr(), challenge) == 0 })
}

// Proves SPEC §9 (plan step C6): when a wildcard's certificate fails three attempts in a row blue raises the certificate alarm for "*.<label>.<zone>" once, and `portalgun check` reports it as it does for a static name; when it recovers, the failures are gone from blue's report and from check, and the alarm is not raised again.
func TestWildcardAlarmAndCheckEndToEnd(t *testing.T) {
	const (
		static = "span.example.test"
		label  = "life"
		base   = label + ".example.test"
		fixed  = "web." + base
		wild   = "*." + base
	)
	lg, x, al := &blueLog{}, &wire{}, &alarms{}
	dead, err := freeTCPPort()
	if err != nil {
		t.Fatal(err)
	}
	w, removeForward := startWildcardWorld(t, static, label, fixed, fmt.Sprintf("127.0.0.1:%d", dead), lg, func(c *blue.Config) {
		c.DialContext = x.dial
		c.ReconnectMin, c.ReconnectMax = 5*time.Millisecond, 100*time.Millisecond
		c.ReportSoon = 100 * time.Millisecond
		c.AlarmEvery = 100 * time.Millisecond
		c.Alarm = al.record
	})
	defer func() {
		if t.Failed() {
			t.Logf("authority log:\n%s", authority.Log())
		}
	}()
	failures := func() int {
		if o := w.blue.Overview(); o.Wildcard != nil {
			return o.Wildcard.Failures
		}
		return 0
	}
	alarmLine := "portal-blue alarm: certificate " + wild
	count := func() int { return al.count("certificate " + wild) }

	// The admin's side: a registry made by the commands, which knows this
	// portal, and a transport that gives red's own status.
	tmp := t.TempDir()
	env := admin.Env{Dir: filepath.Join(tmp, "admin"), Clock: w.clock, Resolver: &records{}}
	portalgun := func(args ...string) (int, string) {
		t.Helper()
		var out bytes.Buffer
		e := env
		e.Stdin, e.Stdout, e.Stderr = strings.NewReader(""), &out, &out
		return admin.Run(context.Background(), e, args), out.String()
	}
	must := func(want int, args ...string) string {
		t.Helper()
		code, out := portalgun(args...)
		if code != want {
			t.Fatalf("portalgun %s: exit %d, want %d:\n%s", strings.Join(args, " "), code, want, out)
		}
		return out
	}
	out := must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--by-hand")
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
	// The registry's admin key is not the world's, so its pushes go to a red
	// of its own that is never served, and only the status is the world's.
	pushRed, err := red.New(red.Config{TunnelName: mustName(t, tunnelName), AdminKey: adminKey, Key: redPriv, Clock: w.clock})
	if err != nil {
		t.Fatal(err)
	}
	env.Transport = &statusOnly{pushDirect: pushDirect{red: w.red, clock: w.clock}, pusher: &pushDirect{red: pushRed, clock: w.clock}}
	must(0, "gateway", "add", "red1", "push@public.example.test", "--zone", "example.test", "--prepared", redSigner.Public().String())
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
	// check runs once blue's report to red holds a wildcard certificate that
	// ready accepts.
	wildCert := w.wildCert
	checkSays := func(wait string, ready func(grant.Certificate) bool) string {
		t.Helper()
		var out string
		testutil.Eventually(t, 30*time.Second, wait, func() bool {
			c, ok := wildCert()
			if !ok || !ready(c) {
				return false
			}
			_, out = portalgun("check")
			return true
		})
		return out
	}

	// Three failures in a row, each by a tunnel coming up more than fifteen
	// minutes after the last.
	testutil.Eventually(t, 60*time.Second, "the first attempt failed", func() bool { return failures() >= 1 })
	for n := 2; n <= 3; n++ {
		w.skip(16 * time.Minute)
		w.reconnect(x, lg)
		testutil.Eventually(t, 60*time.Second, fmt.Sprintf("attempt %d failed", n), func() bool { return failures() >= n })
	}
	testutil.Eventually(t, 20*time.Second, "the certificate alarm for the wildcard", func() bool { return count() == 1 })
	// Once: it was raised by the third failure and not before.
	if al.count("certificate "+static) != 0 {
		t.Errorf("the alarm was raised for the static name: %v", al.lines)
	}
	out = checkSays("the report to carry three failures", func(c grant.Certificate) bool { return c.Failures >= 3 })
	want := "the certificate for " + wild + " has failed three attempts or more in a row"
	if !strings.Contains(out, want) {
		t.Errorf("check does not say %q:\n%s", want, out)
	}
	if code, _ := portalgun("check"); code == 0 {
		t.Error("check finds nothing wrong with a wildcard failing three times")
	}

	// Recovery: the authority's question now reaches red, and the next
	// tunnel (after the fifteen minutes) starts the delays again.
	removeForward()
	t.Cleanup(resolver.ForwardTXT("_acme-challenge."+base, w.red.DNSAddr()))
	w.skip(16 * time.Minute)
	w.reconnect(x, lg)
	testutil.Eventually(t, 60*time.Second, "the wildcard's certificate", func() bool {
		o := w.blue.Overview()
		return o.Wildcard != nil && o.Wildcard.CertificateExpires != 0 && o.Wildcard.Failures == 0
	})
	out = checkSays("the report to carry the certificate and no failures", func(c grant.Certificate) bool { return c.NotAfter != 0 && c.Failures == 0 })
	if strings.Contains(out, "the certificate for "+wild) {
		t.Errorf("check still reports the wildcard's certificate after recovery:\n%s", out)
	}
	if n := count(); n != 1 {
		t.Errorf("the alarm %q was raised %d times; want once: %v", alarmLine, n, al.lines)
	}
}

// statusOnly is the admin's transport when its key is not the world's: a
// push goes to pusher, and the status is the world's red's own.
type statusOnly struct {
	pushDirect
	pusher *pushDirect
}

func (s *statusOnly) Push(ctx context.Context, a, b string, file []byte) ([]byte, error) {
	return s.pusher.Push(ctx, a, b, file)
}
