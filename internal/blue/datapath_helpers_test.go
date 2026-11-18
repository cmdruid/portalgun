package blue

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/cmdruid/portalgun/internal/grant"
)

// startData starts blue with cfg applied to its configuration, a service
// running handler, and a grant serving app.example.test and www.example.test
// from it.
func startData(t *testing.T, cfg func(*Config), handler http.Handler) (*fixture, *httptest.Server) {
	t.Helper()
	svc := httptest.NewServer(handler)
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: cfg})
	port := servicePort(t, svc)
	f.sendGrant(static("app.example.test", grant.AccessOpen, port), static("www.example.test", grant.AccessOpen, port))
	f.waitServing("app.example.test", "www.example.test")
	return f, svc
}

// protocols names the two HTTP versions blue speaks to browsers.
var protocols = []struct {
	name string
	h2   bool
}{{"HTTP/1.1", false}, {"HTTP/2", true}}

// counter counts the requests a service has received.
type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) add() {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
}

func (c *counter) get() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// rawConn is a browser's HTTP/1.1 connection through red, written by hand.
type rawConn struct {
	t  *testing.T
	tc *tls.Conn
	br *bufio.Reader
}

func (f *fixture) raw(t *testing.T) *rawConn {
	t.Helper()
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	_ = tc.SetDeadline(time.Now().Add(within))
	return &rawConn{t: t, tc: tc, br: bufio.NewReader(tc)}
}

func (c *rawConn) write(s string) {
	c.t.Helper()
	if _, err := io.WriteString(c.tc, s); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

// response reads one response and its whole body.
func (c *rawConn) response(method string) (*http.Response, string) {
	c.t.Helper()
	resp, err := http.ReadResponse(c.br, &http.Request{Method: method})
	if err != nil {
		c.t.Fatalf("read response: %v", err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		c.t.Fatalf("read body: %v", err)
	}
	return resp, string(b)
}

// closed waits until the connection has been closed by blue: a read ends
// in an error that is not the test's own deadline.
func (c *rawConn) closed() {
	c.t.Helper()
	_, err := io.Copy(io.Discard, c.br)
	if err != nil && isTimeout(err) {
		c.t.Fatalf("the connection was not closed within %v", within)
	}
}

// h2Conn is a browser's HTTP/2 connection through red, written frame by
// frame, so that a test can send what Go's client never would.
type h2Conn struct {
	t        *testing.T
	tc       *tls.Conn
	fr       *http2.Framer
	dec      *hpack.Decoder
	settings []http2.Setting
}

func (f *fixture) rawH2(t *testing.T) *h2Conn {
	t.Helper()
	return f.rawH2With(t)
}

// rawH2With is rawH2 with settings sent as the browser's own.
func (f *fixture) rawH2With(t *testing.T, settings ...http2.Setting) *h2Conn {
	t.Helper()
	tc, err := f.dialTLS(ctxWithin(t), "app.example.test", "h2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tc.Close() })
	if p := tc.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("negotiated %q", p)
	}
	_ = tc.SetDeadline(time.Now().Add(within))
	if _, err := io.WriteString(tc, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	c := &h2Conn{t: t, tc: tc, fr: http2.NewFramer(tc, tc), dec: hpack.NewDecoder(4096, nil)}
	if err := c.fr.WriteSettings(settings...); err != nil {
		t.Fatal(err)
	}
	for {
		fr, err := c.fr.ReadFrame()
		if err != nil {
			t.Fatalf("no settings from the server: %v", err)
		}
		if sf, ok := fr.(*http2.SettingsFrame); ok && !sf.IsAck() {
			_ = sf.ForeachSetting(func(s http2.Setting) error {
				c.settings = append(c.settings, s)
				return nil
			})
			if err := c.fr.WriteSettingsAck(); err != nil {
				t.Fatal(err)
			}
			return c
		}
	}
}

// request sends one request on stream id: fields in order, pseudo-fields
// first, and body, if not nil, in one DATA frame.
func (c *h2Conn) request(id uint32, fields [][2]string, body []byte) {
	c.t.Helper()
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range fields {
		if err := enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}); err != nil {
			c.t.Fatal(err)
		}
	}
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: buf.Bytes(), EndStream: body == nil, EndHeaders: true}); err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		if err := c.fr.WriteData(id, true, body); err != nil {
			c.t.Fatal(err)
		}
	}
}

// requestOpen sends the headers of a request on stream id and leaves the
// stream open for a body.
func (c *h2Conn) requestOpen(id uint32, fields [][2]string) {
	c.t.Helper()
	var buf bytes.Buffer
	enc := hpack.NewEncoder(&buf)
	for _, f := range fields {
		if err := enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}); err != nil {
			c.t.Fatal(err)
		}
	}
	if err := c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: buf.Bytes(), EndHeaders: true}); err != nil {
		c.t.Fatal(err)
	}
}

// h2Answer is what came back on a stream.
type h2Answer struct {
	status string
	header http.Header
	body   string
	reset  bool // the stream was reset, or the connection ended, before an answer
}

// answer reads frames until stream id has a final answer, or is reset.
func (c *h2Conn) answer(id uint32) h2Answer {
	c.t.Helper()
	var a h2Answer
	for {
		fr, err := c.fr.ReadFrame()
		if err != nil {
			a.reset = true
			return a
		}
		switch fr := fr.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				_ = c.fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !fr.IsAck() {
				_ = c.fr.WritePing(true, fr.Data)
			}
		case *http2.GoAwayFrame:
			if fr.LastStreamID < id {
				a.reset = true
				return a
			}
		case *http2.RSTStreamFrame:
			if fr.StreamID == id {
				a.reset = a.status == ""
				return a
			}
		case *http2.HeadersFrame:
			if fr.StreamID != id {
				continue
			}
			fields, err := c.dec.DecodeFull(fr.HeaderBlockFragment())
			if err != nil {
				c.t.Fatal(err)
			}
			h := http.Header{}
			status := ""
			for _, f := range fields {
				if f.Name == ":status" {
					status = f.Value
					continue
				}
				h.Add(f.Name, f.Value)
			}
			if strings.HasPrefix(status, "1") {
				continue
			}
			a.status, a.header = status, h
			if fr.StreamEnded() {
				return a
			}
		case *http2.DataFrame:
			if fr.StreamID != id {
				continue
			}
			a.body += string(fr.Data())
			if len(fr.Data()) > 0 {
				_ = c.fr.WriteWindowUpdate(0, uint32(len(fr.Data())))
			}
			if fr.StreamEnded() {
				return a
			}
		}
	}
}

// closed waits until blue has closed the connection.
func (c *h2Conn) closed() {
	c.t.Helper()
	_, err := io.Copy(io.Discard, c.tc)
	if err != nil && isTimeout(err) {
		c.t.Fatalf("the connection was not closed within %v", within)
	}
}

// get sends a GET by Go's client over the given protocol.
func get(t *testing.T, c *http.Client, target string, header http.Header) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	return do(t, c, req)
}

func do(t *testing.T, c *http.Client, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(b)
}

// dialFrom opens a browser stream through red from the address from.
func (f *fixture) dialFrom(ctx context.Context, from netip.AddrPort) (*tls.Conn, error) {
	c, err := f.red.Open(ctx, from)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(c, &tls.Config{ServerName: "app.example.test", RootCAs: f.roots, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// answeredByBlue counts blue's log entries for its own answers.
func (f *fixture) answeredByBlue() []string {
	var out []string
	for _, l := range f.log.all() {
		if strings.Contains(l, "request answered by blue") {
			out = append(out, l)
		}
	}
	return out
}
