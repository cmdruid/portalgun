package blue

import (
	"io"
	"net/http"
	"net/http/httptest"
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
	was := servedAs{ok: true, port: 8080, mode: grant.ModeOpen}
	cases := []struct {
		name string
		was  servedAs
		g    *grant.Grant
		n    names.Name
		want bool
	}{
		// Proves SPEC §5: a connection stays open while the grant in force serves its name as it did.
		{"same", was, g(static("app.example.test", grant.ModeOpen, 8080)), app, true},
		// Proves SPEC §5: a connection stays open when a grant changes only other names.
		{"other names changed", was, g(static("app.example.test", grant.ModeOpen, 8080), static("www.example.test", grant.ModeOpen, 9090)), app, true},
		// Proves SPEC §5: a connection is closed when a grant no longer holds its name.
		{"name removed", was, g(static("www.example.test", grant.ModeOpen, 8080)), app, false},
		// Proves SPEC §5: a connection is closed when a grant changes its entry's port.
		{"port changed", was, g(static("app.example.test", grant.ModeOpen, 8081)), app, false},
		// Proves SPEC §5: a connection is closed when a grant changes its entry's mode.
		{"mode changed", was, g(static("app.example.test", grant.ModeLink, 8080)), app, false},
		// Proves SPEC §5: a connection is closed when the grant in force has expired (none is in force).
		{"expired", was, nil, app, false},
		// Proves SPEC §5: a connection recorded as not served is never kept.
		{"never served", servedAs{}, g(static("www.example.test", grant.ModeOpen, 8080)), www, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := stillServed(c.was, c.g, c.n); got != c.want {
				t.Fatalf("got %v", got)
			}
		})
	}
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

// wsClosedWithin fails the test unless ws is closed by blue within d.
func wsClosedWithin(t *testing.T, ws *websocket.Conn, d time.Duration) {
	t.Helper()
	_ = ws.SetReadDeadline(time.Now().Add(d))
	var s string
	err := websocket.Message.Receive(ws, &s)
	if err == nil {
		t.Fatal("a message arrived on a connection that should be closed")
	}
	if isTimeout(err) {
		t.Fatalf("not closed within %v", d)
	}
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
	f.sendGrant(static("app.example.test", grant.ModeOpen, port), static("www.example.test", grant.ModeOpen, port))
	f.waitServing("app.example.test", "www.example.test")
	return f, ws, port
}

// Proves SPEC §5: when a new grant removes a name, blue closes the
// connections open for it within a second, a WebSocket included, and the
// requests in flight for it end; another name's WebSocket on the same
// tunnel stays open.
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

	f.sendGrant(static("www.example.test", grant.ModeOpen, port))
	wsClosedWithin(t, app, time.Second)
	select {
	case <-svc.ended:
	case <-time.After(time.Second):
		t.Fatal("the request in flight did not end within a second")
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
	f.sendGrant(static("app.example.test", grant.ModeOpen, servicePort(t, other)), static("www.example.test", grant.ModeOpen, deadPort(t)))
	wsClosedWithin(t, app, time.Second)
	wsClosedWithin(t, www, time.Second)
	if res, body := get(t, f.client("app.example.test", false), "https://app.example.test/", nil); res.StatusCode != http.StatusOK || body != "hello from the service" {
		t.Fatalf("new connection: %d %q", res.StatusCode, body)
	}
}

// Proves SPEC §5: when the grant in force expires by blue's time, blue
// closes the connections open for its names, a WebSocket included.
func TestExpiredGrantClosesConnections(t *testing.T) {
	f, _, port := startConns(t)
	f.serial++
	f.sendEnvelope(grantFor(t, f.admin, f.keys.Portal, f.serial, []grant.Entry{static("app.example.test", grant.ModeOpen, port)}, func(g *grant.Grant) {
		g.Expires = g.Signed + 7200
	}))
	testutil.Eventually(t, within, "the short grant in force", func() bool {
		o := f.blue.Overview()
		return o.Grant != nil && o.Grant.Serial == f.serial
	})
	app := f.openWS(t, "app.example.test")
	wsEchoes(t, app)
	f.clock.Advance(7201 * time.Second)
	wsClosedWithin(t, app, time.Second)
	if f.blue.Overview().Grant != nil {
		t.Fatal("the grant is still in force")
	}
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
