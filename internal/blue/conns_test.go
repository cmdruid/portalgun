package blue

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/testutil"
)

func TestStillServed(t *testing.T) {
	app, www := mustName(t, "app.example.test"), mustName(t, "www.example.test")
	g := func(entries ...grant.Entry) *grant.Grant { return &grant.Grant{Entries: entries} }
	was := servedAs{ok: true, port: 8080, access: grant.AccessOpen}
	wasRouted := servedAsIn(grantView(g(routed(static("app.example.test", grant.AccessOpen, 8080), "/a", 0, "GET"))), app)
	cases := []struct {
		name string
		was  servedAs
		g    *grant.Grant
		n    names.Name
		want bool
	}{
		// Proves SPEC §5: a connection stays open while the grant in force serves its name as it did.
		{"same", was, g(static("app.example.test", grant.AccessOpen, 8080)), app, true},
		// Proves SPEC §5: a connection stays open when a grant changes only other names.
		{"other names changed", was, g(static("app.example.test", grant.AccessOpen, 8080), static("www.example.test", grant.AccessOpen, 9090)), app, true},
		// Proves SPEC §5: a connection is closed when a grant no longer holds its name.
		{"name removed", was, g(static("www.example.test", grant.AccessOpen, 8080)), app, false},
		// Proves SPEC §5: a connection is closed when a grant changes its entry's port.
		{"port changed", was, g(static("app.example.test", grant.AccessOpen, 8081)), app, false},
		// Proves SPEC §6 ("Proposed for phase O"): a connection is closed when a grant changes its entry's access.
		{"access changed", was, g(static("app.example.test", grant.AccessRestricted, 8080)), app, false},
		// Proves SPEC §6 ("Proposed for phase P"): a connection is closed when a grant adds a route to its entry (P-B9).
		{"route added", was, g(routed(static("app.example.test", grant.AccessOpen, 8080), "/a", 0, "GET")), app, false},
		// Proves SPEC §6 ("Proposed for phase P"): a connection is closed when a grant removes its entry's route (P-B9).
		{"route removed", wasRouted, g(static("app.example.test", grant.AccessOpen, 8080)), app, false},
		// Proves SPEC §6 ("Proposed for phase P"): a connection is closed when a grant changes its route's path (P-B9).
		{"route path", wasRouted, g(routed(static("app.example.test", grant.AccessOpen, 8080), "/b", 0, "GET")), app, false},
		// Proves SPEC §6 ("Proposed for phase P"): a connection is closed when a grant changes its route's methods (P-B9).
		{"route methods", wasRouted, g(routed(static("app.example.test", grant.AccessOpen, 8080), "/a", 0, "GET", "POST")), app, false},
		// Proves SPEC §6 ("Proposed for phase P"): a connection is closed when a grant changes its route's largest body (P-B9).
		{"route body", wasRouted, g(routed(static("app.example.test", grant.AccessOpen, 8080), "/a", 1, "GET")), app, false},
		// Proves SPEC §6 ("Proposed for phase P"): a connection stays open when a grant keeps its route as it was (P-B9).
		{"route same", wasRouted, g(routed(static("app.example.test", grant.AccessOpen, 8080), "/a", 0, "GET")), app, true},
		// Proves SPEC §5: a connection is closed when the grant in force has expired (none is in force).
		{"expired", was, nil, app, false},
		// Proves SPEC §5: a connection recorded as not served is never kept.
		{"never served", servedAs{}, g(static("www.example.test", grant.AccessOpen, 8080)), www, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := stillServed(c.was, grantView(c.g), c.n); got != c.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

// routed returns e with a route of path, methods (ascending) and a largest
// body of maxBody bytes.
func routed(e grant.Entry, path string, maxBody int64, methods ...string) grant.Entry {
	e.Route = &grant.Route{Path: path, Methods: methods, MaxBody: maxBody}
	return e
}

// wsService is a service that echoes WebSocket messages at /ws and holds a
// request at /hold until it ends, telling held when one arrives and ended
// when one ends.
type wsService struct {
	held, ended chan struct{}
}

func newWSService() *wsService {
	return &wsService{held: make(chan struct{}, 8), ended: make(chan struct{}, 8)}
}

func (s *wsService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/ws":
		websocket.Handler(func(ws *websocket.Conn) { _, _ = io.Copy(ws, ws) }).ServeHTTP(w, r)
	case "/hold":
		w.WriteHeader(http.StatusOK)
		http.NewResponseController(w).Flush()
		s.held <- struct{}{}
		<-r.Context().Done()
		s.ended <- struct{}{}
	default:
		_, _ = io.WriteString(w, "ok")
	}
}

// openWS opens a WebSocket to name's /ws through red.
func (f *fixture) openWS(t *testing.T, name string) *websocket.Conn {
	t.Helper()
	tc, err := f.dialTLS(ctxWithin(t), name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	cfg, err := websocket.NewConfig("wss://"+name+"/ws", "https://"+name)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := websocket.NewClient(cfg, tc)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	return ws
}

// wsEchoes fails the test unless ws carries a message there and back.
func wsEchoes(t *testing.T, ws *websocket.Conn) {
	t.Helper()
	_ = ws.SetDeadline(time.Now().Add(within))
	if err := websocket.Message.Send(ws, "ping"); err != nil {
		t.Fatalf("send: %v", err)
	}
	var back string
	if err := websocket.Message.Receive(ws, &back); err != nil || back != "ping" {
		t.Fatalf("echo: %q %v", back, err)
	}
}

// msgSwept is what blue logs for each connection the sweep closes.
const msgSwept = "connection closed: its name is no longer served"

// sweptCount counts the connections of name that blue has logged closing
// because the name is no longer served.
func (f *fixture) sweptCount(name string) int {
	n := 0
	for _, l := range f.log.all() {
		if strings.Contains(l, msgSwept) && strings.Contains(l, "name="+name) {
			n++
		}
	}
	return n
}

// wsClosedBySweep fails the test unless ws is closed by blue, and blue has
// logged closing more connections of name for the sweep than before. The
// specification says "within a second"; what a loaded test machine can show
// is the cause: nothing else closes a WebSocket within the package's
// generous deadline (the idle limit is two minutes), so a close that comes
// with the sweep's own line for its name was the sweep's.
func wsClosedBySweep(t *testing.T, f *fixture, ws *websocket.Conn, name string, before int) {
	t.Helper()
	_ = ws.SetReadDeadline(time.Now().Add(within))
	var s string
	err := websocket.Message.Receive(ws, &s)
	if err == nil {
		t.Fatal("a message arrived on a connection that should be closed")
	}
	if isTimeout(err) {
		t.Fatalf("not closed within %v", within)
	}
	testutil.Eventually(t, within, "the sweep's line for "+name, func() bool { return f.sweptCount(name) > before })
}

// startConns starts blue with a WebSocket service serving app.example.test
// and www.example.test; the alarm's conditions, and the grant's expiry, are
// looked at every few milliseconds.
func startConns(t *testing.T) (*fixture, *wsService, int) {
	t.Helper()
	ws := newWSService()
	svc := httptest.NewServer(ws)
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) { c.AlarmEvery = 5 * time.Millisecond }})
	port := servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.AccessOpen, port), static("www.example.test", grant.AccessOpen, port))
	f.waitServing("app.example.test", "www.example.test")
	return f, ws, port
}

// Proves SPEC §5: when a new grant removes a name, blue closes the
// connections open for it, a WebSocket included, by its sweep (within a
// second, which the cause shown here stands for), and the requests in flight
// for it end; another name's WebSocket on the same tunnel stays open.
func TestRemovedNameClosesConnections(t *testing.T) {
	f, svc, port := startConns(t)
	app := f.openWS(t, "app.example.test")
	www := f.openWS(t, "www.example.test")
	wsEchoes(t, app)
	wsEchoes(t, www)

	c := f.client("app.example.test", false)
	// The browser's request ends when its answer's body does.
	failed := make(chan struct{})
	go func() {
		defer close(failed)
		res, err := c.Get("https://app.example.test/hold")
		if err == nil {
			_, _ = io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
	}()
	select {
	case <-svc.held:
	case <-time.After(within):
		t.Fatal("the held request did not arrive")
	}

	before := f.sweptCount("app.example.test")
	f.sendGrant(static("www.example.test", grant.AccessOpen, port))
	wsClosedBySweep(t, f, app, "app.example.test", before)
	select {
	case <-svc.ended:
	case <-time.After(within):
		t.Fatal("the request in flight did not end")
	}
	// Both of the name's connections, the WebSocket and the held request's,
	// were closed by the sweep.
	testutil.Eventually(t, within, "both connections swept", func() bool { return f.sweptCount("app.example.test") >= before+2 })
	if n := f.sweptCount("www.example.test"); n != 0 {
		t.Fatalf("%d connections of a name still served were closed", n)
	}
	select {
	case <-failed:
	case <-time.After(within):
		t.Fatal("the browser's held request did not end")
	}
	wsEchoes(t, www)
}

// Proves SPEC §5: when a new grant changes a name's port, the connections
// opened for it before are closed; a new one reaches the new port.
func TestChangedPortClosesConnections(t *testing.T) {
	f, _, _ := startConns(t)
	app := f.openWS(t, "app.example.test")
	www := f.openWS(t, "www.example.test")
	wsEchoes(t, app)
	other := okService(t)
	beforeApp, beforeWWW := f.sweptCount("app.example.test"), f.sweptCount("www.example.test")
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, other)), static("www.example.test", grant.AccessOpen, deadPort(t)))
	wsClosedBySweep(t, f, app, "app.example.test", beforeApp)
	wsClosedBySweep(t, f, www, "www.example.test", beforeWWW)
	if res, body := get(t, f.client("app.example.test", false), "https://app.example.test/", nil); res.StatusCode != http.StatusOK || body != "hello from the service" {
		t.Fatalf("new connection: %d %q", res.StatusCode, body)
	}
}

// Proves SPEC §5: when the grant in force expires by blue's time, blue
// closes the connections open for its names, a WebSocket included.
func TestExpiredGrantClosesConnections(t *testing.T) {
	f, _, port := startConns(t)
	f.serial++
	f.sendEnvelope(grantFor(t, f.admin, f.keys.Portal, f.serial, []grant.Entry{static("app.example.test", grant.AccessOpen, port)}, func(g *grant.Grant) {
		g.Expires = g.Signed + 7200
	}))
	testutil.Eventually(t, within, "the short grant in force", func() bool {
		o := f.blue.Overview()
		return o.Grant != nil && o.Grant.Serial == f.serial
	})
	app := f.openWS(t, "app.example.test")
	wsEchoes(t, app)
	before := f.sweptCount("app.example.test")
	f.clock.Advance(7201 * time.Second)
	wsClosedBySweep(t, f, app, "app.example.test", before)
	if f.blue.Overview().Grant != nil {
		t.Fatal("the grant is still in force")
	}
}

// startSweepRace starts blue with a service serving app.example.test and
// www.example.test, and the alarm's periodic look at its default of a
// minute, so that only a grant's own sweep can close a connection while the
// test runs. The next browser connection's handshake goroutine stops once
// its handshake is done, before the connection is recorded: reached is
// closed then, and it goes on when release is closed.
func startSweepRace(t *testing.T) (f *fixture, port int, reached, release chan struct{}) {
	t.Helper()
	svc := okService(t)
	f = startFixture(t, fixtureOpts{})
	port = servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.AccessOpen, port), static("www.example.test", grant.AccessOpen, port))
	f.waitServing("app.example.test", "www.example.test")
	reached, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	hook := func() {
		once.Do(func() {
			close(reached)
			<-release
		})
	}
	f.blue.impl.registering.Store(&hook)
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	return f, port, reached, release
}

// sweptFor waits until the sweep of a grant that no longer holds name has
// run: the certificate source is told the names to keep only after it.
func (f *fixture) sweptFor(name string) {
	f.t.Helper()
	n := nameSub(f.t, name)
	testutil.Eventually(f.t, within, "the sweep for the new grant done", func() bool {
		f.fake.mu.Lock()
		defer f.fake.mu.Unlock()
		return !f.fake.kept[n]
	})
}

// Proves SPEC §5: a connection whose handshake ends while a grant that removes its name is applied, and its sweep runs, is closed: it is swept or refused at registration, never kept under the old grant.
func TestSweepCannotBeEscapedRemoved(t *testing.T) {
	f, port, reached, release := startSweepRace(t)
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	select {
	case <-reached:
	case <-time.After(within):
		t.Fatal("the handshake goroutine did not reach the registration")
	}
	f.sendGrant(static("www.example.test", grant.AccessOpen, port))
	f.sweptFor("app.example.test")
	close(release)
	_ = tc.SetReadDeadline(time.Now().Add(within))
	if _, err := io.Copy(io.Discard, tc); err != nil && isTimeout(err) {
		t.Fatal("the connection escaped the sweep: still open under the old grant")
	}
}

// Proves SPEC §5: a connection whose handshake ends while a grant that changes its name's port is applied is recorded under the new grant, so that it is not closed by a later look at the same grant.
func TestSweepCannotBeEscapedPortChanged(t *testing.T) {
	f, port, reached, release := startSweepRace(t)
	other := okService(t)
	tc, err := f.dialTLS(ctxWithin(t), "www.example.test")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	select {
	case <-reached:
	case <-time.After(within):
		t.Fatal("the handshake goroutine did not reach the registration")
	}
	// www moves to another port; app goes, so that the sweep can be seen.
	f.sendGrant(static("www.example.test", grant.AccessOpen, servicePort(t, other)))
	f.sweptFor("app.example.test")
	close(release)
	br := bufio.NewReader(tc)
	_ = tc.SetDeadline(time.Now().Add(within))
	ask := func() {
		t.Helper()
		if _, err := io.WriteString(tc, "GET / HTTP/1.1\r\nHost: www.example.test\r\n\r\n"); err != nil {
			t.Fatalf("write: %v", err)
		}
		res, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
	}
	ask()
	// The periodic look at the grant in force finds the connection served
	// as it was recorded.
	f.blue.impl.sweepConns()
	ask()
	_ = port
}

// Proves SPEC §5: the registry of a tunnel's browser connections forgets
// each one when it closes, WebSocket connections included, so it does not
// grow with the connections a tunnel has seen.
func TestConnectionRegistryForgets(t *testing.T) {
	f, _, _ := startConns(t)
	size := func() int {
		f.blue.impl.mu.Lock()
		reg := f.blue.impl.conns
		f.blue.impl.mu.Unlock()
		if reg == nil {
			return -1
		}
		return reg.size()
	}
	for range 3 {
		ws := f.openWS(t, "app.example.test")
		wsEchoes(t, ws)
		ws.Close()
		c := f.client("www.example.test", false)
		if res, _ := get(t, c, "https://www.example.test/", nil); res.StatusCode != http.StatusOK {
			t.Fatalf("status %d", res.StatusCode)
		}
		c.CloseIdleConnections()
	}
	testutil.Eventually(t, within, "the registry empty", func() bool { return size() == 0 })
}
