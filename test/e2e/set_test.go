package e2e

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/hello"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §6 ("Proposed for phase P"): `set` changes a restricted portal
// in place, end to end by commands alone. A key made before any change keeps
// reaching the portal by the same name through every change. A route added
// by `set --route` cuts the WebSocket opened before it, and the route binds
// new requests; a second `set --route` refuses the old route's path; `set
// --to` cuts the connections open to the old destination, says on standard
// error that the key now reaches the new destination, and the key reaches
// the new service; `set --to` a socket moves the portal there (P-B1, P-B3,
// P-B8, P-B9, P-B10).
func TestSetEndToEnd(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the socket's owner must not be root")
	}
	l := startLifeWorld(t)
	tokenRE := regexp.MustCompile(`^([A-Za-z0-9_-]{43})\n$`)
	code, kout, kerr := l.admin("key", "generate", lifeName)
	km := tokenRE.FindStringSubmatch(kout)
	if code != 0 || km == nil {
		t.Fatalf("key generate: exit %d, %q, %q", code, kout, kerr)
	}
	key := km[1]
	client := l.client()
	get := func(path string) (int, string) {
		t.Helper()
		req, err := http.NewRequest("GET", "https://"+lifeName+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+key)
		resp, err := client.Do(req)
		if err != nil {
			client.CloseIdleConnections()
			return 0, ""
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}
	// waitFor waits until GET path with the key answers status, and body if
	// it is not "".
	waitFor := func(what, path string, status int, body string) {
		t.Helper()
		testutil.Eventually(t, 60*time.Second, what, func() bool {
			s, b := get(path)
			return s == status && (body == "" || b == body)
		})
	}
	openWS := func() *websocket.Conn {
		t.Helper()
		conn, err := l.w.dialTLS(lifeName)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := websocket.NewConfig("wss://"+lifeName+"/ws", "https://"+lifeName)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Header = http.Header{"Authorization": {"Bearer " + key}}
		ws, err := websocket.NewClient(cfg, conn)
		if err != nil {
			t.Fatalf("the WebSocket with the key: %v", err)
		}
		t.Cleanup(func() { ws.Close() })
		var got string
		if err := websocket.Message.Send(ws, "hi"); err != nil {
			t.Fatal(err)
		}
		if err := websocket.Message.Receive(ws, &got); err != nil || got != "hi" {
			t.Fatalf("echo: %q, %v", got, err)
		}
		return ws
	}
	set := func(args ...string) (string, string) {
		t.Helper()
		code, out, errs := l.admin(append([]string{"set", lifeName}, args...)...)
		if code != 0 || !strings.Contains(out, "portal "+lifeName+" changed\n") || !strings.Contains(out, "gateway red1: accepted") {
			t.Fatalf("set %v: exit %d, %q, %q", args, code, out, errs)
		}
		return out, errs
	}

	waitFor("the key served", "/", http.StatusOK, "service at "+lifeName)
	ws := openWS()

	// A route added: the WebSocket opened before it is cut, and a new
	// request off the route is refused.
	if _, errs := set("--route", "GET:/a"); errs != "" {
		t.Fatalf("a route change said %q", errs)
	}
	readEnds(t, ws, 60*time.Second, "the WebSocket opened before the route")
	waitFor("the route served", "/a", http.StatusOK, "")
	if s, _ := get("/ws"); s != http.StatusNotFound {
		t.Fatalf("off the route: %d", s)
	}
	// Another route: the old one's path is refused.
	set("--route", "GET:/b")
	waitFor("the old route refused", "/a", http.StatusNotFound, "")
	if s, _ := get("/b"); s != http.StatusOK {
		t.Fatalf("the new route: %d", s)
	}

	// A new destination: the connections to the old one are cut, and the
	// key made for it reaches the new service by the same name.
	set("--no-route")
	testutil.Eventually(t, 60*time.Second, "the route removed", func() bool { s, _ := get("/b"); s2, _ := get("/x"); return s == 200 && s2 == 200 })
	ws = openWS()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "the second service")
	}))
	t.Cleanup(second.Close)
	out, errs := set("--to", strconv.Itoa(second.Listener.Addr().(*net.TCPAddr).Port))
	if !strings.Contains(out, " restricted - - active - keys 1 links 0\n") ||
		errs != "1 key made for the old destination is now sent to the new one; remove it if the new service must not see it (key revoke)\n" {
		t.Fatalf("set --to: %q %q", out, errs)
	}
	readEnds(t, ws, 60*time.Second, "the WebSocket to the old destination")
	waitFor("the key at the new destination", "/", http.StatusOK, "the second service")

	// To a socket: one account runs everything here, so the socket is blue's
	// own and blue answers 502 without reaching it; the key passed, and the
	// name leads to the socket.
	sockDir := filepath.Join(t.TempDir(), "svc")
	if err := os.Mkdir(sockDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "s.sock")
	sln, err := hello.ListenSocket(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	ssrv := &http.Server{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("blue reached a socket of its own account") })}
	go func() { _ = ssrv.Serve(sln) }()
	t.Cleanup(func() { ssrv.Close() })
	set("--to", sockPath)
	waitFor("the key at the socket", "/", http.StatusBadGateway, "")
}
