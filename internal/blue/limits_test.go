package blue

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

// The slow-body tests' rule: each 300 ms of waiting must bring 300 bytes.
const (
	testWindow = 300 * time.Millisecond
	testRate   = 1000
)

func slowBodyConfig(c *Config) {
	c.BodyWindow = testWindow
	c.BodyRate = testRate
}

// bodyService answers a POST with the number of bytes its body held, and
// anything else with "ok".
func bodyService() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			io.WriteString(w, "ok")
			return
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			return
		}
		io.WriteString(w, strconv.FormatInt(n, 10))
	})
}

// trickle writes one byte every tick to w until stop is closed or a write
// fails. The ticker paces the client's input; nothing in the test waits on it.
func trickle(w io.Writer, every time.Duration, stop <-chan struct{}) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			if _, err := w.Write([]byte("t")); err != nil {
				return
			}
		}
	}
}

// paced is a body that brings chunk bytes every tick, n times.
type paced struct {
	tick  *time.Ticker
	chunk int
	n     int
}

func (p *paced) Read(b []byte) (int, error) {
	if p.n == 0 {
		p.tick.Stop()
		return 0, io.EOF
	}
	<-p.tick.C
	p.n--
	k := min(p.chunk, len(b))
	for i := range b[:k] {
		b[i] = 'p'
	}
	return k, nil
}

// Proves SPEC §11: a request body slower than the limit is ended with 408
// and Connection: close, and the connection is closed (HTTP/1.1).
func TestSlowBodyStalledHTTP1(t *testing.T) {
	f, _ := startData(t, slowBodyConfig, bodyService())
	c := f.raw(t)
	c.write("POST / HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 1000\r\n\r\n0123456789")
	resp, body := c.response("POST")
	if resp.StatusCode != 408 || body != bodyRequestTimeout || !resp.Close {
		t.Fatalf("status %d body %q close %v; want 408 closing the connection", resp.StatusCode, body, resp.Close)
	}
	c.closed()
	if l := waitLog(t, f, 1); len(l) != 1 || !strings.Contains(l[0], ruleSlowBody) {
		t.Fatalf("log %q", l)
	}
}

// Proves SPEC §11: a request body slower than the limit is ended with 408
// over HTTP/2, the stream ends, and the connection's other streams go on.
func TestSlowBodyStalledHTTP2(t *testing.T) {
	f, _ := startData(t, slowBodyConfig, bodyService())
	h := f.rawH2(t)
	h.requestOpen(1, [][2]string{{":method", "POST"}, {":scheme", "https"}, {":path", "/"}, {":authority", "app.example.test"}, {"content-length", "1000"}})
	if err := h.fr.WriteData(1, false, []byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	a := h.answer(1)
	if a.status != "408" || a.body != bodyRequestTimeout {
		t.Fatalf("status %q body %q reset %v; want 408", a.status, a.body, a.reset)
	}
	h.request(3, [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "app.example.test"}}, nil)
	if a := h.answer(3); a.status != "200" || a.body != "ok" {
		t.Fatalf("next stream: status %q body %q", a.status, a.body)
	}
}

// Proves SPEC §11: a client that trickles its body below the rate is ended,
// over HTTP/1.1 and HTTP/2.
func TestSlowBodyTrickle(t *testing.T) {
	f, _ := startData(t, slowBodyConfig, bodyService())
	t.Run("HTTP/1.1", func(t *testing.T) {
		c := f.raw(t)
		c.write("POST / HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 100000\r\n\r\n")
		stop := make(chan struct{})
		defer close(stop)
		go trickle(c.tc, 30*time.Millisecond, stop)
		resp, _ := c.response("POST")
		if resp.StatusCode != 408 {
			t.Fatalf("status %d; want 408", resp.StatusCode)
		}
		c.closed()
	})
	t.Run("HTTP/2", func(t *testing.T) {
		pr, pw := io.Pipe()
		stop := make(chan struct{})
		defer close(stop)
		defer pw.Close()
		go trickle(pw, 30*time.Millisecond, stop)
		req, _ := http.NewRequest("POST", "https://app.example.test/", pr)
		resp, _ := do(t, f.client("app.example.test", true), req)
		if resp.StatusCode != 408 {
			t.Fatalf("status %d; want 408", resp.StatusCode)
		}
	})
}

// Proves SPEC §11: a client that sends its body above the rate, over many
// windows, is not refused.
func TestBodyAboveRate(t *testing.T) {
	f, _ := startData(t, slowBodyConfig, bodyService())
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			// 100 bytes every 20 ms is 5000 bytes a second, for about 1.6 s.
			body := &paced{tick: time.NewTicker(20 * time.Millisecond), chunk: 100, n: 80}
			req, _ := http.NewRequest("POST", "https://app.example.test/", body)
			resp, got := do(t, f.client("app.example.test", p.h2), req)
			if resp.StatusCode != 200 || got != "8000" {
				t.Fatalf("status %d body %q", resp.StatusCode, got)
			}
		})
	}
}

// Proves SPEC §11: a small body that ends before a window is over is never
// refused.
func TestSmallBodyAccepted(t *testing.T) {
	f, _ := startData(t, slowBodyConfig, bodyService())
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", "https://app.example.test/", strings.NewReader("x"))
			resp, got := do(t, f.client("app.example.test", p.h2), req)
			if resp.StatusCode != 200 || got != "1" {
				t.Fatalf("status %d body %q", resp.StatusCode, got)
			}
		})
	}
}

// smallBuffers makes each connection a listener accepts take in at most
// about 64 kB before its reader reads them, so that a slow reader soon holds
// its writer back.
type smallBuffers struct{ net.Listener }

func (l smallBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(64 << 10)
	}
	return c, err
}

// Proves SPEC §11: a service that reads slowly does not make the client
// guilty: a fast client whose body the service takes in below the rate, over
// many windows, is not refused.
func TestSlowServiceFastClient(t *testing.T) {
	// More than the buffers between the client and the service hold, so
	// that the service's pace holds the client back for many windows.
	const size = 3 << 20
	svc := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 32 kB every 20 ms is 1.6 MB a second, below the rate.
		tick := time.NewTicker(20 * time.Millisecond)
		defer tick.Stop()
		buf := make([]byte, 32<<10)
		var n int
		for {
			<-tick.C
			k, err := io.ReadFull(r.Body, buf)
			n += k
			if err != nil {
				break
			}
		}
		io.WriteString(w, strconv.Itoa(n))
	}))
	svc.Listener = smallBuffers{svc.Listener}
	svc.Start()
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		// Over HTTP/2 this once failed with 408, and not for a loaded
		// machine: the stream's read deadline, left set after a read,
		// fired while blue was held up writing to the service, and the
		// rest of the body was refused (TestBodyNoDeadlineWhileNotReading).
		c.BodyWindow = 100 * time.Millisecond
		c.BodyRate = 2 << 20 // 2 MB a second: 200 kB each window
	}})
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)))
	f.waitServing("app.example.test")
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", "https://app.example.test/", strings.NewReader(strings.Repeat("f", size)))
			resp, got := do(t, f.client("app.example.test", p.h2), req)
			if resp.StatusCode != 200 || got != strconv.Itoa(size) {
				t.Fatalf("status %d body %q", resp.StatusCode, got)
			}
		})
	}
}

// Proves SPEC §11: only time blue spends waiting for the client counts. A
// service that takes nothing for several windows in the middle of a body,
// while the client is ready with all of it, does not get the client refused.
func TestServicePausesMidBody(t *testing.T) {
	const size = 2 << 20
	const window = 100 * time.Millisecond
	svc := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Take a little, so that blue has read from the client and is now
		// held up by the service; then take nothing for five windows.
		first := make([]byte, 4<<10)
		n, _ := io.ReadFull(r.Body, first)
		pause := time.NewTimer(5 * window)
		defer pause.Stop()
		<-pause.C
		rest, _ := io.Copy(io.Discard, r.Body)
		io.WriteString(w, strconv.Itoa(n+int(rest)))
	}))
	svc.Listener = smallBuffers{svc.Listener}
	svc.Start()
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		c.BodyWindow = window
		c.BodyRate = 1 << 20
	}})
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)))
	f.waitServing("app.example.test")
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			req, _ := http.NewRequest("POST", "https://app.example.test/", strings.NewReader(strings.Repeat("p", size)))
			resp, got := do(t, f.client("app.example.test", p.h2), req)
			if resp.StatusCode != 200 || got != strconv.Itoa(size) {
				t.Fatalf("status %d body %q: the client was refused for the service's pause", resp.StatusCode, got)
			}
		})
	}
}

// Proves SPEC §11: a request body that stalls after the service has begun to
// answer ends the answer: the HTTP/1.1 connection is closed, the HTTP/2
// stream reset, and blue logs the rule.
func TestSlowBodyAfterAnswerBegun(t *testing.T) {
	f, _ := startData(t, slowBodyConfig, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Without this, the service's own server would read the rest of a
		// small body before sending the answer's head.
		http.NewResponseController(w).EnableFullDuplex()
		w.WriteHeader(200)
		io.WriteString(w, "begun;")
		w.(http.Flusher).Flush()
		io.Copy(io.Discard, r.Body)
	}))
	t.Run("HTTP/1.1", func(t *testing.T) {
		c := f.raw(t)
		c.write("POST / HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 1000\r\n\r\n0123456789")
		resp, err := http.ReadResponse(c.br, &http.Request{Method: "POST"})
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("answer: %v", err)
		}
		if _, err := io.ReadAll(resp.Body); err == nil {
			t.Fatal("the answer ended cleanly")
		}
		c.closed()
	})
	t.Run("HTTP/2", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pw.Close()
		go pw.Write([]byte("0123456789"))
		req, _ := http.NewRequest("POST", "https://app.example.test/", pr)
		resp, err := f.client("app.example.test", true).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("status %d; want the service's 200", resp.StatusCode)
		}
		if _, err := io.ReadAll(resp.Body); err == nil {
			t.Fatal("the answer ended cleanly")
		}
	})
	// The second, within a second of the first, is left out of the log and
	// counted (logAnswer's gate).
	if l := waitLog(t, f, 1); len(l) != 1 || !strings.Contains(l[0], ruleSlowBody) {
		t.Fatalf("log %q", l)
	}
}

// Proves SPEC §11: a stream on which no TLS hello arrives is closed after
// the handshake limit.
func TestHandshakeLimitNoHello(t *testing.T) {
	f, _ := startData(t, func(c *Config) { c.HandshakeLimit = 300 * time.Millisecond }, bodyService())
	c, err := f.red.Open(ctxWithin(t), browserAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(within))
	if _, err := io.Copy(io.Discard, c); err != nil && isTimeout(err) {
		t.Fatal("the stream was not closed")
	}
}

// Proves SPEC §11: a handshake that stalls after the hello is closed after
// the handshake limit, though the header limit is far longer.
func TestHandshakeLimitMidway(t *testing.T) {
	f, _ := startData(t, func(c *Config) { c.HandshakeLimit = 300 * time.Millisecond }, bodyService())
	hello := clientHello(t)
	c, err := f.red.Open(ctxWithin(t), browserAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(within))
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	// Blue answers the hello, then waits for the rest, which never comes.
	n, err := io.Copy(io.Discard, c)
	if err != nil && isTimeout(err) {
		t.Fatal("the stream was not closed")
	}
	if n == 0 {
		t.Fatal("blue did not answer the hello")
	}
}

// clientHello returns the bytes of a browser's first handshake record for
// app.example.test.
func clientHello(t *testing.T) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		tls.Client(a, &tls.Config{ServerName: "app.example.test", NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12}).Handshake()
		a.Close()
	}()
	br := bufio.NewReader(b)
	head := make([]byte, 5)
	if _, err := io.ReadFull(br, head); err != nil {
		t.Fatal(err)
	}
	rest := make([]byte, int(head[3])<<8|int(head[4]))
	if _, err := io.ReadFull(br, rest); err != nil {
		t.Fatal(err)
	}
	return append(head, rest...)
}

// Proves SPEC §11: the handshake limit ends with the handshake: a request
// whose answer comes after it is served on the same connection.
func TestHandshakeLimitEndsWithHandshake(t *testing.T) {
	const limit = 200 * time.Millisecond
	f, _ := startData(t, func(c *Config) { c.HandshakeLimit = limit }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The service answers late; the delay is the case under test.
		late := time.NewTimer(3 * limit)
		defer late.Stop()
		select {
		case <-late.C:
		case <-r.Context().Done():
			return
		}
		io.WriteString(w, "late")
	}))
	c := f.raw(t)
	for i := 0; i < 2; i++ {
		c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
		if resp, body := c.response("GET"); resp.StatusCode != 200 || body != "late" {
			t.Fatalf("status %d body %q", resp.StatusCode, body)
		}
	}
}

// Proves SPEC §11: a request whose headers do not arrive within the header
// limit has its connection closed.
func TestHeaderLimit(t *testing.T) {
	var hits counter
	f, _ := startData(t, func(c *Config) { c.HeaderLimit = 300 * time.Millisecond }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.add() }))
	c := f.raw(t)
	c.write("GET / HTTP/1.1\r\nHost: app.exa")
	c.closed()
	if hits.get() != 0 {
		t.Fatal("the service saw a request")
	}
}

// Proves SPEC §11: request headers larger than the limit are refused, and
// the limit is the one configured.
func TestHeaderSizeLimit(t *testing.T) {
	var hits counter
	svc := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.add() })
	t.Run("default", func(t *testing.T) {
		f, _ := startData(t, nil, svc)
		c := f.raw(t)
		c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\nX-Big: " + strings.Repeat("b", 80<<10) + "\r\n\r\n")
		if resp, _ := c.response("GET"); resp.StatusCode != 431 {
			t.Fatalf("status %d; want 431", resp.StatusCode)
		}
		c = f.raw(t)
		c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\nX-Big: " + strings.Repeat("b", 60<<10) + "\r\n\r\n")
		if resp, _ := c.response("GET"); resp.StatusCode != 200 {
			t.Fatalf("status %d under the limit", resp.StatusCode)
		}
	})
	t.Run("configured", func(t *testing.T) {
		f, _ := startData(t, func(c *Config) { c.MaxHeaderBytes = 1024 }, svc)
		c := f.raw(t)
		c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\nX-Big: " + strings.Repeat("b", 8<<10) + "\r\n\r\n")
		if resp, _ := c.response("GET"); resp.StatusCode != 431 {
			t.Fatalf("status %d; want 431", resp.StatusCode)
		}
		// Over HTTP/2, headers whose total is too large get Go's 431; one
		// field larger than the whole limit ends the connection.
		h := f.rawH2(t)
		many := [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "app.example.test"}}
		for i := range 16 {
			many = append(many, [2]string{"x-big-" + strconv.Itoa(i), strings.Repeat("b", 200)})
		}
		h.request(1, many, nil)
		if a := h.answer(1); a.status != "431" {
			t.Fatalf("HTTP/2: status %q reset %v; want 431", a.status, a.reset)
		}
		h = f.rawH2(t)
		h.request(1, [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "app.example.test"}, {"x-big", strings.Repeat("b", 8<<10)}}, nil)
		if a := h.answer(1); a.status != "431" && !a.reset {
			t.Fatalf("HTTP/2: status %q; want 431 or the connection ended", a.status)
		}
	})
	if n := hits.get(); n != 1 {
		t.Fatalf("the service saw %d requests; want the one under the limit", n)
	}
}

// Proves SPEC §11: an idle keep-alive connection is closed after the idle
// limit, over HTTP/1.1 and HTTP/2.
func TestIdleLimit(t *testing.T) {
	f, _ := startData(t, func(c *Config) { c.IdleLimit = 300 * time.Millisecond }, bodyService())
	c := f.raw(t)
	c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	if resp, _ := c.response("GET"); resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	c.closed()
	h := f.rawH2(t)
	h.request(1, [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "app.example.test"}}, nil)
	if a := h.answer(1); a.status != "200" {
		t.Fatalf("status %q", a.status)
	}
	h.closed()
}

// Proves SPEC §11: blue's own answers, and its log, hold nothing of the
// request: not its path, query, headers, body or address.
func TestOwnAnswersHoldNothingOfRequest(t *testing.T) {
	const token = "Zq9leakcheck"
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The body first, so that the service's server notices when blue
		// closes the connection.
		io.Copy(io.Discard, r.Body)
		if strings.HasPrefix(r.URL.Path, "/wait") {
			<-r.Context().Done()
		}
	}))
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) {
		slowBodyConfig(c)
		c.ServiceWait = 200 * time.Millisecond
	}})
	f.sendGrant(static("app.example.test", grant.AccessOpen, servicePort(t, svc)), static("www.example.test", grant.AccessOpen, deadPort(t)))
	f.waitServing("app.example.test", "www.example.test")

	path := "/wait/" + token + "?q=" + token
	hdr := "X-Token: " + token + "\r\nCookie: t=" + token + "\r\n"
	cases := []struct {
		name, sni, request string
		code               int
	}{
		{"421", "app.example.test", "GET " + path + " HTTP/1.1\r\nHost: www.example.test\r\n" + hdr + "\r\n", 421},
		{"400", "app.example.test", "GET " + path + " HTTP/1.1\r\nHost: app.example.test\r\nUpgrade: " + token + "\r\nConnection: Upgrade\r\n" + hdr + "\r\n", 400},
		{"405", "app.example.test", "CONNECT app.example.test:443 HTTP/1.1\r\nHost: app.example.test:443\r\n" + hdr + "Content-Length: 12\r\n\r\n" + token, 405},
		{"408", "app.example.test", "POST /" + token + "?q=" + token + " HTTP/1.1\r\nHost: app.example.test\r\n" + hdr + "Content-Length: 1000\r\n\r\n" + token, 408},
		{"502", "www.example.test", "POST " + path + " HTTP/1.1\r\nHost: www.example.test\r\n" + hdr + "Content-Length: 12\r\n\r\n" + token, 502},
		{"504", "app.example.test", "POST " + path + " HTTP/1.1\r\nHost: app.example.test\r\n" + hdr + "Content-Length: 12\r\n\r\n" + token, 504},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := f.dialTLS(ctxWithin(t), tc.sni)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(within))
			c := &rawConn{t: t, tc: conn, br: bufio.NewReader(conn)}
			c.write(tc.request)
			resp, body := c.response(strings.Fields(tc.request)[0])
			if resp.StatusCode != tc.code {
				t.Fatalf("status %d; want %d", resp.StatusCode, tc.code)
			}
			if strings.Contains(body, token) {
				t.Fatalf("body %q holds the request", body)
			}
			for k, v := range resp.Header {
				if strings.Contains(k+strings.Join(v, ""), token) {
					t.Fatalf("header %s: %q holds the request", k, v)
				}
			}
		})
	}
	lines := waitLog(t, f, len(cases))
	if len(lines) != len(cases) {
		t.Fatalf("%d log entries for %d answers: %q", len(lines), len(cases), lines)
	}
	for _, l := range f.log.all() {
		if strings.Contains(l, token) || strings.Contains(l, browserAddr.Addr().String()) {
			t.Fatalf("log line holds the request: %q", l)
		}
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "INFO ") || !strings.Contains(l, "rule=") {
			t.Fatalf("log entry %q", l)
		}
	}
	// The 421's entry names the handshake's name, which passed the name
	// rules, and not the host, which did not pass the request rule.
	if !strings.Contains(lines[0], "name=app.example.test") || strings.Contains(lines[0], "www") {
		t.Fatalf("421 entry %q", lines[0])
	}
}

// Proves SPEC §11: an answer whose headers are larger than the header limit
// is not passed on (the visitor is told the service did not answer, 502),
// and one within the limit is.
func TestAnswerHeaderSizeLimit(t *testing.T) {
	big := 0
	svc := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("b", big))
	})
	f, _ := startData(t, nil, svc)
	for _, tc := range []struct{ size, want int }{{80 << 10, 502}, {32 << 10, 200}} {
		big = tc.size
		c := f.raw(t)
		c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
		if resp, _ := c.response("GET"); resp.StatusCode != tc.want {
			t.Fatalf("an answer with %d bytes of header: status %d; want %d", tc.size, resp.StatusCode, tc.want)
		}
	}
}
