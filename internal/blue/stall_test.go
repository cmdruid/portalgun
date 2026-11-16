package blue

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// getFields are the fields of a browser's GET of path on app.example.test.
func getFields(path string) [][2]string {
	return [][2]string{{":method", "GET"}, {":scheme", "https"}, {":authority", "app.example.test"}, {":path", path}}
}

// zeroWindow is the setting of a browser that grants its streams no window
// at all: the server may send headers, and no byte of a body.
var zeroWindow = http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}

// Proves SPEC §11: an HTTP/2 stream that cannot be written to for thirty seconds (WriteStall) is reset, and what it held is released.
func TestWriteStallResetsStream(t *testing.T) {
	body := strings.Repeat("x", 64<<10)
	f, _ := startData(t, func(c *Config) { c.WriteStall = 300 * time.Millisecond }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	c := f.rawH2With(t, zeroWindow)
	g0 := runtime.NumGoroutine()
	const streams = 10
	for i := range streams {
		c.request(uint32(1+2*i), getFields("/"), nil)
	}
	reset := map[uint32]bool{}
	for len(reset) < streams {
		fr, err := c.fr.ReadFrame()
		if err != nil {
			t.Fatalf("after %d of %d streams reset: %v", len(reset), streams, err)
		}
		switch fr := fr.(type) {
		case *http2.HeadersFrame:
			// Decoded, to keep the header table in step for the answer
			// read below.
			if _, err := c.dec.DecodeFull(fr.HeaderBlockFragment()); err != nil {
				t.Fatal(err)
			}
		case *http2.DataFrame:
			if len(fr.Data()) > 0 {
				t.Fatal("a body was written with no window")
			}
		case *http2.RSTStreamFrame:
			reset[fr.StreamID] = true
		case *http2.GoAwayFrame:
			t.Fatal("the connection was ended, not the streams")
		}
	}
	// Every handler has returned, and with it the connection to the
	// service it held.
	testutil.Eventually(t, within, "the goroutines of the stalled streams gone", func() bool { return runtime.NumGoroutine() <= g0 })
	// The connection itself lives on: a new stream gets its answer's head
	// (and, with no window, is reset in its turn).
	c.request(uint32(1+2*streams), getFields("/"), nil)
	if a := c.answer(uint32(1 + 2*streams)); a.status != "200" {
		t.Fatalf("a new stream: %+v", a)
	}
}

// Proves SPEC §11: a slow HTTP/2 download that keeps moving is not cut by the write stall limit, however long it takes.
func TestWriteStallSparesSlowStream(t *testing.T) {
	const stall = time.Second
	const size = 48 << 10
	body := strings.Repeat("y", size)
	f, _ := startData(t, func(c *Config) { c.WriteStall = stall }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	c := f.rawH2With(t, zeroWindow)
	c.request(1, getFields("/"), nil)
	// The browser lets the body in 512 bytes at a time, every 50 ms: the
	// whole of it takes almost five stall periods.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				if err := c.fr.WriteWindowUpdate(1, 512); err != nil {
					return
				}
			}
		}
	})
	defer wg.Wait()
	defer close(stop)
	got := 0
	for {
		fr, err := c.fr.ReadFrame()
		if err != nil {
			t.Fatalf("after %d bytes: %v", got, err)
		}
		switch fr := fr.(type) {
		case *http2.RSTStreamFrame:
			t.Fatalf("reset after %d bytes", got)
		case *http2.GoAwayFrame:
			t.Fatalf("connection ended after %d bytes", got)
		case *http2.DataFrame:
			got += len(fr.Data())
			if fr.StreamEnded() {
				if got != size {
					t.Fatalf("got %d bytes; want %d", got, size)
				}
				return
			}
		}
	}
}

// endlessService writes to every request until a write fails, and then
// tells cut.
func endlessService(cut chan<- struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("z", 32<<10))
		for {
			if _, err := w.Write(chunk); err != nil {
				select {
				case cut <- struct{}{}:
				default:
				}
				return
			}
		}
	})
}

// Proves SPEC §11: an HTTP/1.1 connection whose response cannot be written for thirty seconds (WriteStall) is closed.
func TestWriteStallClosesHTTP1(t *testing.T) {
	cut := make(chan struct{}, 1)
	f, _ := startData(t, func(c *Config) { c.WriteStall = 300 * time.Millisecond }, endlessService(cut))
	c := f.raw(t)
	c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	if _, err := http.ReadResponse(c.br, &http.Request{Method: "GET"}); err != nil {
		t.Fatal(err)
	}
	// The browser reads no more.
	select {
	case <-cut:
	case <-time.After(within):
		t.Fatal("the stalled response was not ended")
	}
	c.closed()
}

// Proves SPEC §11: a slow HTTP/1.1 download that keeps moving is not cut by the write stall limit.
func TestWriteStallSparesSlowHTTP1(t *testing.T) {
	const size = 1 << 20
	body := strings.Repeat("w", size)
	f, _ := startData(t, func(c *Config) { c.WriteStall = 500 * time.Millisecond }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	c := f.raw(t)
	c.write("GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	resp, err := http.ReadResponse(c.br, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// 4 kB every 10 ms: the megabyte takes some five stall periods.
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	buf := make([]byte, 4<<10)
	got := 0
	for got < size {
		<-tick.C
		n, err := io.ReadFull(resp.Body, buf[:min(len(buf), size-got)])
		got += n
		if err != nil {
			t.Fatalf("after %d bytes: %v", got, err)
		}
	}
}

// Proves SPEC §11: the write stall limit counts only time the browser takes to accept the answer: a service that takes longer than WriteStall to begin its answer, and again between its pieces, does not get a browser that takes everything at once cut.
func TestWriteStallSparesSlowService(t *testing.T) {
	const stall = 100 * time.Millisecond
	f, _ := startData(t, func(c *Config) { c.WriteStall = stall }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pause := func() {
			tm := time.NewTimer(3 * stall)
			defer tm.Stop()
			<-tm.C
		}
		pause()
		_, _ = io.WriteString(w, "first;")
		w.(http.Flusher).Flush()
		pause()
		_, _ = io.WriteString(w, "second")
	}))
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://app.example.test/", nil)
			resp, got := do(t, f.client("app.example.test", p.h2), req)
			if resp.StatusCode != 200 || got != "first;second" {
				t.Fatalf("status %d body %q", resp.StatusCode, got)
			}
		})
	}
}

// Proves SPEC §11: one HTTP/2 connection may have at most MaxStreams streams open; the server says so, and a stream beyond them is refused.
func TestMaxStreams(t *testing.T) {
	var held counter
	release := make(chan struct{})
	defer close(release)
	f, _ := startData(t, func(c *Config) { c.MaxStreams = 3 }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		held.add()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	c := f.rawH2(t)
	var advertised uint32
	for _, s := range c.settings {
		if s.ID == http2.SettingMaxConcurrentStreams {
			advertised = s.Val
		}
	}
	if advertised != 3 {
		t.Fatalf("the server allows %d streams; want 3", advertised)
	}
	for i := range 3 {
		c.request(uint32(1+2*i), getFields("/"), nil)
	}
	testutil.Eventually(t, within, "three streams held", func() bool { return held.get() == 3 })
	c.request(7, getFields("/"), nil)
	if a := c.answer(7); !a.reset {
		t.Fatalf("a fourth stream was answered: %+v", a)
	}
	if held.get() != 3 {
		t.Fatalf("the service saw %d requests", held.get())
	}
}

// Proves SPEC §11: an HTTP/2 connection whose peer has gone silent is pinged after the idle limit, and closed when the ping is not answered in PingTimeout.
func TestPingSilentPeer(t *testing.T) {
	f, _ := startData(t, func(c *Config) {
		c.IdleLimit = 300 * time.Millisecond
		c.PingTimeout = 300 * time.Millisecond
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	// A stream is held open, so the idle limit of a connection with no
	// streams does not apply.
	t.Run("silent", func(t *testing.T) {
		c := f.rawH2(t)
		c.request(1, getFields("/hold"), nil)
		pings := 0
		for {
			fr, err := c.fr.ReadFrame()
			if err != nil {
				if isTimeout(err) {
					t.Fatalf("the connection was not closed (%d pings)", pings)
				}
				break
			}
			if p, ok := fr.(*http2.PingFrame); ok && !p.IsAck() {
				pings++
			}
		}
		if pings == 0 {
			t.Fatal("closed without a ping")
		}
	})
	t.Run("answering", func(t *testing.T) {
		c := f.rawH2(t)
		c.request(1, getFields("/hold"), nil)
		for pings := 0; pings < 3; {
			fr, err := c.fr.ReadFrame()
			if err != nil {
				t.Fatalf("after %d pings: %v", pings, err)
			}
			switch fr := fr.(type) {
			case *http2.PingFrame:
				if !fr.IsAck() {
					pings++
					if err := c.fr.WritePing(true, fr.Data); err != nil {
						t.Fatal(err)
					}
				}
			case *http2.GoAwayFrame:
				t.Fatalf("a connection that answers its pings was ended after %d", pings)
			}
		}
	})
}

// Proves SPEC §11: at most MaxRequests requests are in flight in a machine at once, across its connections; one more gets blue's fixed 503, logged at most once a second.
func TestMaxRequests(t *testing.T) {
	ws := newWSService()
	svc := httptest.NewServer(ws)
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) { c.MaxRequests = 2 }})
	port := servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.ModeOpen, port), static("www.example.test", grant.ModeOpen, port))
	f.waitServing("app.example.test", "www.example.test")

	ctx, cancel := context.WithCancel(context.Background())
	var holds sync.WaitGroup
	for _, name := range []string{"app.example.test", "www.example.test"} {
		c := f.client(name, false)
		holds.Go(func() {
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+name+"/hold", nil)
			if res, err := c.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
			}
		})
	}
	for range 2 {
		select {
		case <-ws.held:
		case <-time.After(within):
			t.Fatal("the held requests did not arrive")
		}
	}
	h2 := f.client("app.example.test", true)
	start := time.Now()
	for range 4 {
		res, body := get(t, h2, "https://app.example.test/", nil)
		if res.StatusCode != http.StatusServiceUnavailable || body != bodyClosing {
			t.Fatalf("over the limit: %d %q", res.StatusCode, body)
		}
	}
	elapsed := time.Since(start)
	lines := 0
	for _, l := range f.log.all() {
		if strings.Contains(l, ruleBusy) {
			lines++
		}
	}
	if lines < 1 || lines > 1+int(elapsed/time.Second) {
		t.Fatalf("%d log lines for 4 refusals in %v", lines, elapsed)
	}
	cancel()
	holds.Wait()
	testutil.Eventually(t, within, "a request served once the held ones ended", func() bool {
		res, err := h2.Get("https://app.example.test/")
		if err != nil {
			return false
		}
		res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
}

// Proves SPEC §11: an open WebSocket counts toward MaxRequests while it is open.
func TestMaxRequestsCountsWebSockets(t *testing.T) {
	ws := newWSService()
	svc := httptest.NewServer(ws)
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) { c.MaxRequests = 1 }})
	port := servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.ModeOpen, port))
	f.waitServing("app.example.test")
	conn := f.openWS(t, "app.example.test")
	wsEchoes(t, conn)
	c := f.client("app.example.test", false)
	if res, _ := get(t, c, "https://app.example.test/", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("with a WebSocket open: %d", res.StatusCode)
	}
	conn.Close()
	testutil.Eventually(t, within, "a request served once the WebSocket closed", func() bool {
		res, err := c.Get("https://app.example.test/")
		if err != nil {
			return false
		}
		res.Body.Close()
		return res.StatusCode == http.StatusOK
	})
}

// captureHello returns the first handshake record a Go client with cfg
// sends.
func captureHello(t *testing.T, cfg *tls.Config) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer b.Close()
	go func() {
		_ = tls.Client(a, cfg).Handshake()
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

// stalledHandshake opens a browser stream, writes hello and nothing more,
// and returns how many bytes blue sent before it closed the stream, and how
// long after the hello was written.
func stalledHandshake(t *testing.T, f *fixture, hello []byte) (int64, time.Duration) {
	t.Helper()
	c, err := f.red.Open(ctxWithin(t), browserAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(within))
	start := time.Now()
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, c)
	if err != nil && isTimeout(err) {
		t.Fatal("the stream was not closed")
	}
	return n, time.Since(start)
}

// Proves SPEC §11: a challenge handshake (a hello offering the challenge protocol alone) that stalls after blue's answer is closed after ChallengeHandshakeLimit; a browser's handshake keeps the whole handshake limit.
func TestChallengeHandshakeLimit(t *testing.T) {
	const limit = 2 * time.Second
	f, _ := startData(t, func(c *Config) {
		c.HandshakeLimit = limit
		c.ChallengeHandshakeLimit = 100 * time.Millisecond
	}, bodyService())
	cert, err := f.ca.issueFor("app.example.test", f.fake.key, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.fake.mu.Lock()
	f.fake.challengeCert = cert // the authority is validating the name
	f.fake.mu.Unlock()

	challenge := captureHello(t, &tls.Config{ServerName: "app.example.test", NextProtos: []string{acmeTLS1}, MinVersion: tls.VersionTLS12})
	n, took := stalledHandshake(t, f, challenge)
	if n == 0 {
		t.Fatal("blue did not answer the challenge hello")
	}
	if took >= limit {
		t.Fatalf("a stalled challenge handshake held its place for %v", took)
	}

	browser := captureHello(t, &tls.Config{ServerName: "app.example.test", NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
	n, took = stalledHandshake(t, f, browser)
	if n == 0 {
		t.Fatal("blue did not answer the browser's hello")
	}
	if took < limit {
		t.Fatalf("a browser's stalled handshake was closed after %v; want the handshake limit, %v", took, limit)
	}
}

// Proves SPEC §11: a hello for a name blue does not serve (in the grant but not served now, such as a random name not mapped, or absent) is closed with nothing sent, as red closes it; a challenge hello for such a name too; a served name is unaffected.
func TestUnservedNameSilent(t *testing.T) {
	svc := okService(t)
	f := startFixture(t, fixtureOpts{})
	port := servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.ModeOpen, port),
		grant.Entry{Kind: grant.KindRandom, Names: []string{"aaaaaaaaaaaaaaa2.hive.example.test"}, FirstPort: 9000, LastPort: 9009})
	f.waitServing("app.example.test")
	for _, c := range []struct {
		name  string
		sni   string
		proto []string
	}{
		// Proves SPEC §11: a name in the grant that blue does not serve now (a random name not mapped) gets nothing.
		{"not served", "aaaaaaaaaaaaaaa2.hive.example.test", []string{"h2", "http/1.1"}},
		// Proves SPEC §11: a name absent from the grant gets nothing.
		{"absent", "nope.example.test", []string{"h2", "http/1.1"}},
		// Proves SPEC §11: a challenge hello for a name not served gets nothing.
		{"challenge", "aaaaaaaaaaaaaaa2.hive.example.test", []string{acmeTLS1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			hello := captureHello(t, &tls.Config{ServerName: c.sni, NextProtos: c.proto, MinVersion: tls.VersionTLS12})
			if n, _ := stalledHandshake(t, f, hello); n != 0 {
				t.Fatalf("blue sent %d bytes", n)
			}
		})
	}
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
	if err != nil {
		t.Fatalf("served name: %v", err)
	}
	tc.Close()
}

// isSilentRefusal reports whether a handshake failed because blue closed the
// stream with nothing sent: no alert, only the end of the stream.
func isSilentRefusal(err error) bool {
	return err != nil && !isRemoteRefusal(err) && (errors.Is(err, io.EOF) || strings.Contains(err.Error(), "EOF"))
}

// deadlineWriter is a response writer that keeps the write deadlines it is
// given. With block set, each write waits until a deadline in the past ends
// it, as a write to a browser that takes nothing does.
type deadlineWriter struct {
	header http.Header
	block  bool
	mu     sync.Mutex
	set    []time.Time
	ended  chan struct{}
	once   sync.Once
}

func newDeadlineWriter(block bool) *deadlineWriter {
	return &deadlineWriter{header: http.Header{}, block: block, ended: make(chan struct{})}
}

func (w *deadlineWriter) Header() http.Header { return w.header }
func (w *deadlineWriter) WriteHeader(int)     {}
func (w *deadlineWriter) FlushError() error   { return nil }

func (w *deadlineWriter) Write(p []byte) (int, error) {
	if !w.block {
		return len(p), nil
	}
	<-w.ended
	return 0, errors.New("write deadline passed")
}

func (w *deadlineWriter) SetWriteDeadline(t time.Time) error {
	w.mu.Lock()
	w.set = append(w.set, t)
	w.mu.Unlock()
	if !t.IsZero() && t.Before(time.Now()) {
		w.once.Do(func() { close(w.ended) })
	}
	return nil
}

// pending returns the deadlines w was given that would still fire after now.
func (w *deadlineWriter) pending(now time.Time) []time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	var p []time.Time
	for _, t := range w.set {
		if t.After(now) {
			p = append(p, t)
		}
	}
	return p
}

// Proves SPEC §11: the write stall limit counts only time the browser takes to accept the answer: no write deadline of blue's is left set between writes, while blue waits on the service, and a timer of blue's that fires then cuts nothing.
func TestWriteStallNoDeadlineBetweenWrites(t *testing.T) {
	w := newDeadlineWriter(false)
	mt := &meterTimers{}
	clk := testutil.NewClock(time.Now())
	sw := newStallWriter(w, time.Second, clk.Now, mt.after)
	sw.WriteHeader(200)
	if _, err := sw.Write(make([]byte, 3*writePiece)); err != nil {
		t.Fatal(err)
	}
	if err := http.NewResponseController(sw).Flush(); err != nil {
		t.Fatal(err)
	}
	// Blue waits on the service now.
	if d := w.pending(time.Now()); len(d) > 0 {
		t.Fatalf("deadlines left set between writes: %v", d)
	}
	if mt.fire() == 0 {
		t.Fatal("no write was timed")
	}
	if _, err := sw.Write([]byte("more")); err != nil {
		t.Fatalf("a write after the timers fired: %v", err)
	}
	// Once the handler is done, what the server still writes is bounded.
	sw.end()
	if d := w.pending(time.Now()); len(d) != 1 {
		t.Fatalf("deadlines after the handler: %v; want one", d)
	}
}

// Proves SPEC §11: a response that cannot make progress for WriteStall is ended: a write still under way when its time is up is cut.
func TestWriteStallCutsWriteUnderWay(t *testing.T) {
	w := newDeadlineWriter(true)
	mt := &meterTimers{}
	clk := testutil.NewClock(time.Now())
	sw := newStallWriter(w, time.Second, clk.Now, mt.after)
	done := make(chan error, 1)
	go func() {
		_, err := sw.Write([]byte("x"))
		done <- err
	}()
	testutil.Eventually(t, within, "the write under way", func() bool {
		sw.mu.Lock()
		defer sw.mu.Unlock()
		return sw.writing
	})
	mt.fire()
	if err := <-done; err == nil {
		t.Fatal("the stalled write was not ended")
	}
	if _, err := sw.Write([]byte("y")); err == nil {
		t.Fatal("a write after the cut succeeded")
	}
	sw.end()
	if d := w.pending(time.Now()); len(d) > 0 {
		t.Fatalf("deadlines set ahead after a cut: %v", d)
	}
}
