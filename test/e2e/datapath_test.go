package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/testutil"
	"golang.org/x/net/websocket"
)

// ready waits until blue holds a certificate for the world's name.
func (w *world) ready() {
	w.t.Helper()
	n := mustName(w.t, w.name)
	testutil.Eventually(w.t, 60*time.Second, "blue to hold a certificate for its name", func() bool {
		return slices.Contains(w.blue.Serving(), n)
	})
}

func redAddr() string { return "127.0.0.1:" + strconv.Itoa(tlsPort) }

// dialTLS opens an HTTP/1.1 TLS connection to red naming serverName.
func (w *world) dialTLS(serverName string) (*tls.Conn, error) {
	roots, err := authority.IssuerRoots()
	if err != nil {
		w.t.Fatal(err)
	}
	return tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", redAddr(),
		&tls.Config{ServerName: serverName, RootCAs: roots, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
}

// do sends one HTTP/1.1 request on c and reads the answer's status and body.
func do(t *testing.T, c net.Conn, req *http.Request) (int, string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		t.Fatalf("reading the answer: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func newReq(t *testing.T, host string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", "https://"+host+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	return req
}

type captureConn struct{ bytes.Buffer }

func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }

// rawHello returns a real client's TLS hello asking for sni exactly as given.
func rawHello(t *testing.T, sni string) []byte {
	t.Helper()
	ph := strings.Repeat("q", len(sni))
	c := &captureConn{}
	_ = tls.Client(c, &tls.Config{ServerName: ph, NextProtos: []string{"h2", "http/1.1"}, InsecureSkipVerify: true}).Handshake()
	b := c.Bytes()
	if bytes.Count(b, []byte(ph)) != 1 {
		t.Fatal("could not build a hello")
	}
	return bytes.Replace(b, []byte(ph), []byte(sni), 1)
}

// expectNothing sends hello to red and checks the connection ends with no byte sent back.
func expectNothing(t *testing.T, hello []byte) {
	t.Helper()
	c, err := net.Dial("tcp", redAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	n, err := c.Read(make([]byte, 64))
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("after the hello: read %d bytes, error %v; want 0 and EOF", n, err)
	}
}

func quiet() http.Handler { return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}) }

func TestHeadersEndToEnd(t *testing.T) {
	w := startWorld(t, "headers.example.test", withHandler(quiet()))
	w.ready()
	client := w.browser()
	defer client.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "https://"+w.name+"/", nil)
	req.Header.Set("Authorization", "Bearer abc")
	req.Header.Set("Cookie", "a=b; c=d")
	req.Header.Set("X-Custom-Thing", "some value")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	h := (<-w.seen).Header

	// Proves SPEC §11: the visitor's own headers reach the service unchanged.
	for k, v := range map[string]string{"Authorization": "Bearer abc", "Cookie": "a=b; c=d", "X-Custom-Thing": "some value"} {
		if got := h.Values(k); len(got) != 1 || got[0] != v {
			t.Errorf("%s: %q, want %q", k, got, v)
		}
	}
	// Proves SPEC §10: the visitor's address reaches the service as red saw it.
	if got := h.Values("X-Forwarded-For"); len(got) != 1 || got[0] != "127.0.0.1" {
		t.Errorf("X-Forwarded-For: %q", got)
	}
	// Proves SPEC §11: blue sets X-Forwarded-Proto to https.
	if got := h.Values("X-Forwarded-Proto"); len(got) != 1 || got[0] != "https" {
		t.Errorf("X-Forwarded-Proto: %q", got)
	}
	// Proves SPEC §6: blue asks the service to close the connection after its answer, so that no two requests share one.
	if got := h.Values("Connection"); len(got) != 1 || got[0] != "close" {
		t.Errorf("Connection: %q, want close", got)
	}
	// Proves SPEC §11: blue adds nothing else. Accept-Encoding and User-Agent are the Go client's own, Content-Length is HTTP's, Connection: close blue's for its connection to the service.
	allowed := map[string]bool{"Authorization": true, "Cookie": true, "X-Custom-Thing": true, "X-Forwarded-For": true,
		"X-Forwarded-Proto": true, "Accept-Encoding": true, "User-Agent": true, "Content-Length": true, "Connection": true}
	for k := range h {
		if !allowed[k] {
			t.Errorf("the service saw a header nobody sent: %s: %q", k, h[k])
		}
	}
}

func TestForgedHeadersEndToEnd(t *testing.T) {
	w := startWorld(t, "forged.example.test", withHandler(quiet()))
	w.ready()
	client := w.browser()
	defer client.CloseIdleConnections()
	req, _ := http.NewRequest("GET", "https://"+w.name+"/", nil)
	req.Header["X-Forwarded-For"] = []string{"203.0.113.9"}
	req.Header["Forwarded"] = []string{"for=203.0.113.9"}
	req.Header["X-Real-Ip"] = []string{"203.0.113.9"}
	req.Header["X-Portalgun-Link"] = []string{"forged"}
	req.Header["X_Portalgun_Session"] = []string{"forged"}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	h := (<-w.seen).Header
	// Proves SPEC §11: X-Forwarded-For is exactly the address red saw, whatever the visitor sent.
	if got := h.Values("X-Forwarded-For"); len(got) != 1 || got[0] != "127.0.0.1" {
		t.Errorf("X-Forwarded-For: %q", got)
	}
	// Proves SPEC §11: forwarded, x-real-ip and x-portalgun- names (underscores read as hyphens) are removed.
	for k, v := range h {
		n := strings.ReplaceAll(strings.ToLower(k), "_", "-")
		if n == "forwarded" || n == "x-real-ip" || strings.HasPrefix(n, "x-portalgun-") {
			t.Errorf("a forged header reached the service: %s: %q", k, v)
		}
		for _, x := range v {
			if strings.Contains(x, "203.0.113.9") || x == "forged" {
				t.Errorf("a forged value reached the service: %s: %q", k, v)
			}
		}
	}
}

func TestBodiesAndStreamsEndToEnd(t *testing.T) {
	release := make(chan struct{})
	pieces := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = rw.Write(b)
	})
	mux.HandleFunc("/stream", func(rw http.ResponseWriter, r *http.Request) {
		for i, p := range []string{"first", "secnd", "third"} {
			if i > 0 {
				select {
				case <-pieces:
				case <-r.Context().Done():
					return
				}
			}
			_, _ = rw.Write([]byte(p))
			rw.(http.Flusher).Flush()
		}
	})
	mux.HandleFunc("/slow", func(rw http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
			_, _ = rw.Write([]byte("done"))
		case <-r.Context().Done():
		}
	})
	w := startWorld(t, "bodies.example.test", withHandler(mux))
	w.ready()
	client := w.browser()
	defer client.CloseIdleConnections()
	url := "https://" + w.name

	big := bytes.Repeat([]byte("0123456789abcdef"), 300*1000/16)
	resp, err := client.Post(url+"/echo", "application/octet-stream", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// Proves SPEC §11: a 300 kB request body arrives intact and is answered in full.
	if resp.StatusCode != 200 || !bytes.Equal(got, big) {
		t.Errorf("echo: status %d, %d bytes back of %d", resp.StatusCode, len(got), len(big))
	}

	resp, err = client.Get(url + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, want := range []string{"first", "secnd", "third"} {
		piece := make([]byte, 5)
		_, err := io.ReadFull(resp.Body, piece)
		// Proves SPEC §11: each flushed piece reaches the client before the service writes the next.
		if err != nil || string(piece) != want {
			t.Fatalf("piece %q: got %q, %v", want, piece, err)
		}
		if want != "third" {
			pieces <- struct{}{} // only now may the service write the next
		}
	}

	type result struct {
		code int
		body string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		r, err := client.Get(url + "/slow")
		if err != nil {
			done <- result{err: err}
			return
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		done <- result{code: r.StatusCode, body: string(b)}
	}()
	// The echo and stream requests were recorded too; wait for the slow one's.
	for i := 0; i < 3; i++ {
		select {
		case r := <-done:
			t.Fatalf("answered before it was released: %+v", r)
		case <-w.seen:
		}
	}
	close(release)
	r := <-done
	// Proves SPEC §11: an answer that comes late, within the wait for the service, is delivered.
	if r.err != nil || r.code != 200 || r.body != "done" {
		t.Errorf("slow answer: %+v", r)
	}
}

func TestWebSocketEndToEnd(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/ws", websocket.Handler(func(c *websocket.Conn) {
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
	w := startWorld(t, "ws.example.test", withHandler(mux))
	w.ready()
	conn, err := w.dialTLS(w.name)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := websocket.NewConfig("wss://"+w.name+"/ws", "https://"+w.name)
	if err != nil {
		t.Fatal(err)
	}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	for _, m := range []string{"one", "two", "three"} {
		if err := websocket.Message.Send(ws, m); err != nil {
			t.Fatal(err)
		}
		var got string
		err := websocket.Message.Receive(ws, &got)
		// Proves SPEC §11: a WebSocket upgrade over HTTP/1.1 passes through both red and blue and messages go both ways.
		if err != nil || got != "echo:"+m {
			t.Fatalf("sent %q, got %q, %v", m, got, err)
		}
	}
}

func TestRefusedUpgradeEndToEnd(t *testing.T) {
	w := startWorld(t, "upgrade.example.test", withHandler(quiet()))
	w.ready()
	c, err := w.dialTLS(w.name)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := newReq(t, w.name)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "h2c")
	code, _ := do(t, c, req)
	// Proves SPEC §11: an upgrade that is not a WebSocket's is answered 400 by blue and never reaches the service.
	if code != 400 || len(w.seen) != 0 {
		t.Errorf("status %d, requests at the service %d; want 400 and 0", code, len(w.seen))
	}
}

func TestHostileNamesEndToEnd(t *testing.T) {
	w := startWorld(t, "names.example.test", withHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte("ok"))
	})))
	w.ready()

	c, err := w.dialTLS("NAMES.example.test")
	if err != nil {
		t.Fatalf("a name in capitals: %v", err)
	}
	code, body := do(t, c, newReq(t, w.name))
	// Proves SPEC §5: names compare after lowering ASCII letters, so a name in capitals is served.
	if code != 200 || body != "ok" {
		t.Errorf("a name in capitals: %d %q", code, body)
	}
	c.Close()

	for _, sni := range []string{"nobody.example.test", "xn--nobody-9a.example.test", "xn--names.example.test"} {
		if c, err := w.dialTLS(sni); err == nil {
			c.Close()
			t.Errorf("%s: the handshake succeeded", sni)
		}
		// Proves SPEC §5: a name not granted, or with an xn-- label, is closed with nothing sent.
		expectNothing(t, rawHello(t, sni))
	}
	for _, sni := range []string{"names.example.test.", "na\x01mes.example.test", "names.example.test\x00", "-names.example.test", "names..example.test"} {
		// Proves SPEC §5: a malformed name (trailing dot, control character, empty or hyphen-led label) is closed with nothing sent.
		expectNothing(t, rawHello(t, sni))
	}
}

func TestHostileHostEndToEnd(t *testing.T) {
	w := startWorld(t, "host.example.test", withHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte("ok"))
	})))
	w.ready()
	c, err := w.dialTLS(w.name)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, host := range []string{"other.example.test", w.name + ":8443"} {
		code, _ := do(t, c, newReq(t, host))
		// Proves SPEC §5: a request whose host is not exactly the handshake's name gets 421.
		if code != 421 {
			t.Errorf("host %q: %d, want 421", host, code)
		}
	}
	// Proves SPEC §5: a refused host never reaches the service.
	if len(w.seen) != 0 {
		t.Errorf("the service saw %d requests for refused hosts", len(w.seen))
	}
	code, body := do(t, c, newReq(t, strings.ToUpper(w.name)))
	// Proves SPEC §5: the host compares after lowering ASCII letters, so capitals are served.
	if code != 200 || body != "ok" {
		t.Errorf("host in capitals: %d %q", code, body)
	}
}

func TestLimitEndToEnd(t *testing.T) {
	w := startWorld(t, "limit.example.test", withRedConfig(func(c *red.Config) { c.MaxPerNameSource = 2 }),
		withHandler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write([]byte("ok")) })))
	w.ready()
	var held []*tls.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		c, err := w.dialTLS(w.name)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
		if code, _ := do(t, c, newReq(t, w.name)); code != 200 {
			t.Fatalf("connection %d: %d", i, code)
		}
	}
	// Proves SPEC §11: over the per-name-and-source limit, a new connection is closed with nothing sent.
	expectNothing(t, rawHello(t, w.name))
	if c, err := w.dialTLS(w.name); err == nil {
		c.Close()
		t.Error("a third connection completed its handshake")
	}

	held[0].Close()
	// Proves SPEC §11: once one connection is closed, a new one is accepted.
	testutil.Eventually(t, 10*time.Second, "red to accept a connection after one closed", func() bool {
		c, err := w.dialTLS(w.name)
		if err != nil {
			return false
		}
		held = append(held, c)
		code, _ := do(t, c, newReq(t, w.name))
		return code == 200
	})
}

func TestPort80EndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := red.ServeRedirect(ctx, ln, red.RedirectConfig{Zone: mustName(t, "example.test")}); err != nil {
			t.Errorf("ServeRedirect: %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })
	client := &http.Client{Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, ln.Addr().String())
		}}}
	get := func(host string) *http.Response {
		req, _ := http.NewRequest("GET", "http://"+host+"/a?b=c", nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	r := get("path.example.test")
	// Proves SPEC §11: a name under the zone gets 308 to the same host and path over HTTPS.
	if r.StatusCode != 308 || r.Header.Get("Location") != "https://path.example.test/a?b=c" {
		t.Errorf("got %d, Location %q", r.StatusCode, r.Header.Get("Location"))
	}
	// Proves SPEC §11: a host outside the zone gets 400.
	if r := get("path.example.org"); r.StatusCode != 400 {
		t.Errorf("outside the zone: %d", r.StatusCode)
	}
}
