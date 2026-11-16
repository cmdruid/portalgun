package blue

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"golang.org/x/net/websocket"

	"github.com/cmdruid/portalgun/internal/link"
)

// drip is one keyed request of a dripService: held is told when the request
// has arrived (and, for /drip/, its first chunk is sent), sent each time a
// poke has been answered, ended when the service sees its request end.
type drip struct {
	held, sent, ended, poke chan struct{}
}

// dripService answers /drip/<k> with a streamed answer that sends "first"
// at once and "more" each time the test pokes k, for as long as its request
// lasts: a service always willing to send, as server-sent events are.
// /wait/<k> sends nothing until poked, and then "late". Every other path is
// the wsService's.
type dripService struct {
	ws   *wsService
	mu   sync.Mutex
	keys map[string]*drip
}

func newDripService(ws *wsService) *dripService {
	return &dripService{ws: ws, keys: make(map[string]*drip)}
}

func (s *dripService) key(k string) *drip {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.keys[k]
	if !ok {
		d = &drip{held: make(chan struct{}, 8), sent: make(chan struct{}, 8), ended: make(chan struct{}, 8), poke: make(chan struct{}, 8)}
		s.keys[k] = d
	}
	return d
}

func (s *dripService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	switch {
	case strings.HasPrefix(r.URL.Path, "/drip/"):
		d := s.key(strings.TrimPrefix(r.URL.Path, "/drip/"))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "first")
		_ = rc.Flush()
		d.held <- struct{}{}
		for {
			select {
			case <-d.poke:
				_, _ = io.WriteString(w, "more")
				_ = rc.Flush()
				d.sent <- struct{}{}
			case <-r.Context().Done():
				d.ended <- struct{}{}
				return
			}
		}
	case strings.HasPrefix(r.URL.Path, "/wait/"):
		d := s.key(strings.TrimPrefix(r.URL.Path, "/wait/"))
		d.held <- struct{}{}
		select {
		case <-d.poke:
			_, _ = io.WriteString(w, "late")
			d.sent <- struct{}{}
		case <-r.Context().Done():
			d.ended <- struct{}{}
		}
	case strings.HasPrefix(r.URL.Path, "/wsd/"):
		d := s.key(strings.TrimPrefix(r.URL.Path, "/wsd/"))
		websocket.Handler(func(ws *websocket.Conn) { _, _ = io.Copy(ws, ws) }).ServeHTTP(w, r)
		d.ended <- struct{}{}
	default:
		s.ws.ServeHTTP(w, r)
	}
}

// waitOn fails the test unless ch is told within the deadline.
func waitOn(t *testing.T, ch chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(within):
		t.Fatalf("%s: not within %v", what, within)
	}
}

// h2Stream is what came back on one stream of an h2Mux.
type h2Stream struct {
	status string
	header http.Header
	body   string
	ended  bool // END_STREAM received
	reset  bool // RST_STREAM received
}

// h2Mux is one HTTP/2 connection carrying several streams at once, as a
// browser's connection to a name carries every tab's requests.
type h2Mux struct {
	c       *h2Conn
	enc     *hpack.Encoder
	buf     bytes.Buffer
	streams map[uint32]*h2Stream
	goaway  bool
	closed  bool // the connection ended
}

func (w *lifeWorld) h2Mux(t *testing.T) *h2Mux {
	t.Helper()
	m := &h2Mux{c: w.rawH2(t), streams: map[uint32]*h2Stream{}}
	m.enc = hpack.NewEncoder(&m.buf)
	return m
}

// send opens stream id with a request, the session cookie if not empty,
// and body if not nil. One encoder serves the whole connection, as the
// server's decoder expects.
func (m *h2Mux) send(id uint32, method, path, cookie string, body []byte) {
	m.c.t.Helper()
	m.buf.Reset()
	fields := [][2]string{{":method", method}, {":scheme", "https"}, {":authority", linkHost}, {":path", path}}
	if cookie != "" {
		fields = append(fields, [2]string{"cookie", link.CookieName + "=" + cookie})
	}
	if body != nil {
		fields = append(fields, [2]string{"content-type", "application/x-www-form-urlencoded"})
	}
	if method != "GET" && method != "HEAD" {
		// What a browser sends with a form posted from the name's own page.
		fields = append(fields, browserPostFields()...)
	}
	for _, f := range fields {
		if err := m.enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}); err != nil {
			m.c.t.Fatal(err)
		}
	}
	m.streams[id] = &h2Stream{}
	if err := m.c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: m.buf.Bytes(), EndStream: body == nil, EndHeaders: true}); err != nil {
		m.c.t.Fatal(err)
	}
	if body != nil {
		if err := m.c.fr.WriteData(id, true, body); err != nil {
			m.c.t.Fatal(err)
		}
	}
}

// done reports whether the client has seen stream id end: by its end, a
// reset, or the connection's end.
func (m *h2Mux) done(id uint32) bool {
	s := m.streams[id]
	return s.ended || s.reset || m.closed
}

// describe says, for a failure, where each stream stands.
func (m *h2Mux) describe() string {
	var b strings.Builder
	for id := uint32(1); id < 16; id += 2 {
		if s, ok := m.streams[id]; ok {
			b.WriteString("stream " + strconv.Itoa(int(id)) + ": status " + strconv.Quote(s.status) + ", " + strconv.Itoa(len(s.body)) +
				" bytes, ended " + strconv.FormatBool(s.ended) + ", reset " + strconv.FormatBool(s.reset) + "; ")
		}
	}
	return b.String() + "goaway " + strconv.FormatBool(m.goaway) + ", closed " + strconv.FormatBool(m.closed)
}

// until reads frames until cond holds. A read that times out fails the
// test; a connection that ends is recorded, and cond is asked once more.
func (m *h2Mux) until(what string, cond func() bool) {
	m.c.t.Helper()
	for !cond() {
		if m.closed {
			m.c.t.Fatalf("%s: the connection ended first", what)
		}
		fr, err := m.c.fr.ReadFrame()
		if err != nil {
			if isTimeout(err) {
				m.c.t.Fatalf("%s: not within %v; %s", what, within, m.describe())
			}
			m.closed = true
			continue
		}
		switch fr := fr.(type) {
		case *http2.SettingsFrame:
			if !fr.IsAck() {
				_ = m.c.fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !fr.IsAck() {
				_ = m.c.fr.WritePing(true, fr.Data)
			}
		case *http2.GoAwayFrame:
			m.goaway = true
		case *http2.RSTStreamFrame:
			if s, ok := m.streams[fr.StreamID]; ok {
				s.reset = true
			}
		case *http2.HeadersFrame:
			s, ok := m.streams[fr.StreamID]
			if !ok {
				continue
			}
			fields, err := m.c.dec.DecodeFull(fr.HeaderBlockFragment())
			if err != nil {
				m.c.t.Fatal(err)
			}
			s.header = http.Header{}
			for _, f := range fields {
				if f.Name == ":status" {
					s.status = f.Value
					continue
				}
				s.header.Add(f.Name, f.Value)
			}
			s.ended = s.ended || fr.StreamEnded()
		case *http2.DataFrame:
			if n := len(fr.Data()); n > 0 {
				_ = m.c.fr.WriteWindowUpdate(0, uint32(n))
				_ = m.c.fr.WriteWindowUpdate(fr.StreamID, uint32(n))
			}
			if s, ok := m.streams[fr.StreamID]; ok {
				s.body += string(fr.Data())
				s.ended = s.ended || fr.StreamEnded()
			}
		}
	}
}

// Proves SPEC §6: signing out ends at once the session's streamed answer
// on the very connection that carries the sign-out, as a browser carries
// every tab's requests to a name on one HTTP/2 connection: the sign-out's
// own answer arrives whole, the stream ends with nothing more of the
// service's reaching the client, the service sees its request end, and a
// stream of another link's session on that connection is untouched.
func TestSignOutEndsItsStreamsOnTheSameConnection(t *testing.T) {
	w := startLife(t, nil)
	_, tok1 := w.makeLink(t, linkHost, link.DefaultOptions())
	_, tok2 := w.makeLink(t, linkHost, link.DefaultOptions())
	c1, c2 := w.confirm(t, linkHost, tok1), w.confirm(t, linkHost, tok2)
	a, b := w.drip.key("a"), w.drip.key("b")

	m := w.h2Mux(t)
	m.send(1, "GET", "/drip/a", c1, nil)
	m.send(3, "GET", "/drip/b", c2, nil)
	waitOn(t, a.held, "the session's stream held")
	waitOn(t, b.held, "the other session's stream held")
	a.poke <- struct{}{}
	m.until("the session's stream flows", func() bool { return m.streams[1].body == "firstmore" })

	m.send(5, "POST", logoutPath, c1, nil)
	m.until("the sign-out answered and the session's stream ended", func() bool { return m.done(5) && m.done(1) })
	out := m.streams[5]
	if out.status != "200" || out.body != wantSignedOut || !out.ended {
		t.Fatalf("sign-out: %q %q, ended %v", out.status, out.body, out.ended)
	}
	if v := out.header.Values("set-cookie"); len(v) != 1 || v[0] != expiredCookie {
		t.Fatalf("sign-out: Set-Cookie %q", v)
	}
	if s := m.streams[1]; s.body != "firstmore" || !s.reset || s.ended || m.closed {
		t.Fatalf("the session's stream: %q, ended %v reset %v", s.body, s.ended, s.reset)
	}
	waitOn(t, a.ended, "the service sees the session's request end")

	// Proves SPEC §6: a stream of another link's session on the same connection is untouched.
	b.poke <- struct{}{}
	m.until("the other session's stream still flows", func() bool { return m.streams[3].body == "firstmore" })
}

// Proves SPEC §6: a confirmation that replaces the browser's session ends
// at once the old session's streamed answer on the very connection that
// carries the confirmation; the 303 with the new cookie arrives whole, a
// stream of another link's session is untouched, and the connection then
// serves the new session.
func TestReplacingEndsItsStreamsOnTheSameConnection(t *testing.T) {
	w := startLife(t, nil)
	_, tok1 := w.makeLink(t, linkHost, link.DefaultOptions())
	_, tok2 := w.makeLink(t, linkHost, link.DefaultOptions())
	_, tok3 := w.makeLink(t, linkHost, link.DefaultOptions())
	c1, c2 := w.confirm(t, linkHost, tok1), w.confirm(t, linkHost, tok2)
	a, b := w.drip.key("a"), w.drip.key("b")

	m := w.h2Mux(t)
	m.send(1, "GET", "/drip/a", c1, nil)
	m.send(3, "GET", "/drip/b", c2, nil)
	waitOn(t, a.held, "the old session's stream held")
	waitOn(t, b.held, "the other session's stream held")
	m.until("both streams begin", func() bool { return m.streams[1].body == "first" && m.streams[3].body == "first" })

	w.showPage(t, linkHost, tok3)
	m.send(5, "POST", link.Path, c1, []byte("t="+tok3))
	m.until("the confirmation answered and the old session's stream ended", func() bool { return m.done(5) && m.done(1) })
	got := m.streams[5]
	if got.status != "303" || got.header.Get("location") != "/" || !got.ended {
		t.Fatalf("confirmation: %q, ended %v", got.status, got.ended)
	}
	resp := http.Response{Header: http.Header{"Set-Cookie": got.header.Values("set-cookie")}}
	fresh := sessionCookie(t, &resp)
	if s := m.streams[1]; s.body != "first" || !s.reset || s.ended || m.closed {
		t.Fatalf("the old session's stream: %q, connection closed %v", s.body, m.closed)
	}
	waitOn(t, a.ended, "the service sees the old session's request end")

	// Proves SPEC §6: the same connection serves the new session.
	m.send(7, "GET", "/", fresh, nil)
	m.until("the new session served", func() bool { return m.done(7) })
	if s := m.streams[7]; s.status != "200" {
		t.Fatalf("the new session on the same connection: %q", s.status)
	}
	// Proves SPEC §6: a stream of another link's session on the same connection is untouched.
	b.poke <- struct{}{}
	m.until("the other session's stream still flows", func() bool { return m.streams[3].body == "firstmore" })
}

// Proves SPEC §6: a request of a session still waiting for the service's
// answer when the session ends gets nothing more from the service: its
// stream is ended with no answer, and the service sees its request end.
func TestSignOutEndsAWaitingRequest(t *testing.T) {
	w := startLife(t, nil)
	_, tok := w.makeLink(t, linkHost, link.DefaultOptions())
	c := w.confirm(t, linkHost, tok)
	d := w.drip.key("w")

	m := w.h2Mux(t)
	m.send(1, "GET", "/wait/w", c, nil)
	waitOn(t, d.held, "the service holds the request")
	m.send(3, "POST", logoutPath, c, nil)
	m.until("the sign-out answered and the waiting request ended", func() bool { return m.done(3) && m.done(1) })
	if s := m.streams[3]; s.status != "200" || s.body != wantSignedOut {
		t.Fatalf("sign-out: %q", s.status)
	}
	if s := m.streams[1]; s.status != "" || s.body != "" || !s.reset || m.closed {
		t.Fatalf("the waiting request was answered: %q %q", s.status, s.body)
	}
	waitOn(t, d.ended, "the service sees the waiting request end")
}

// sessionID is the identifier of the session of linkHost whose cookie is
// cookie.
func (w *lifeWorld) sessionID(t *testing.T, cookie string) link.ID {
	t.Helper()
	p := w.blue.impl
	now := p.timeNow()
	p.lmu.Lock()
	defer p.lmu.Unlock()
	s, ok := p.links.Lookup(mustName(t, linkHost), cookie, now)
	if !ok {
		t.Fatal("no such session")
	}
	return s.ID
}

// Proves SPEC §6: what a forwarded request does when its session ends, by
// the cancellation alone (no connection is closed by blue's registry here):
// over HTTP/1.1 a streamed answer is cut off and its connection closed, a
// request waiting for the service's answer gets none and its connection
// is closed, and a WebSocket is closed on the browser's side and the
// service's; the service sees each request end.
func TestCancelledForwards(t *testing.T) {
	for _, c := range []struct {
		what string
		run  func(t *testing.T, w *lifeWorld, cookie string)
	}{
		// Proves SPEC §6: a streamed answer over HTTP/1.1 is cut off.
		{"stream", func(t *testing.T, w *lifeWorld, cookie string) {
			d := w.drip.key("s")
			rc := w.rawTo(t, linkHost)
			rc.write(request("GET", linkHost, "/drip/s", "", cookie))
			resp, err := http.ReadResponse(rc.br, &http.Request{Method: "GET"})
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("the stream did not begin: %v", err)
			}
			waitOn(t, d.held, "the service holds the stream")
			w.blue.impl.cancelForwards([]link.ID{w.sessionID(t, cookie)})
			b, err := io.ReadAll(resp.Body)
			if err == nil || isTimeout(err) || string(b) != "first" {
				t.Fatalf("the stream: %q %v", b, err)
			}
			rc.closed()
			waitOn(t, d.ended, "the service sees the stream end")
		}},
		// Proves SPEC §6: a request waiting for the service's answer over HTTP/1.1 gets none.
		{"waiting", func(t *testing.T, w *lifeWorld, cookie string) {
			d := w.drip.key("w")
			rc := w.rawTo(t, linkHost)
			rc.write(request("GET", linkHost, "/wait/w", "", cookie))
			waitOn(t, d.held, "the service holds the request")
			w.blue.impl.cancelForwards([]link.ID{w.sessionID(t, cookie)})
			b, err := io.ReadAll(rc.br)
			if (err != nil && isTimeout(err)) || len(b) != 0 {
				t.Fatalf("the waiting request was answered (%d bytes) or not ended: %v", len(b), err)
			}
			waitOn(t, d.ended, "the service sees the request end")
		}},
		// Proves SPEC §6: a WebSocket is closed on both sides.
		{"websocket", func(t *testing.T, w *lifeWorld, cookie string) {
			d := w.drip.key("ws")
			tc, err := w.dialTLS(ctxWithin(t), linkHost)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { tc.Close() })
			cfg, err := websocket.NewConfig("wss://"+linkHost+"/wsd/ws", "https://"+linkHost)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Header = http.Header{"Cookie": {link.CookieName + "=" + cookie}}
			ws, err := websocket.NewClient(cfg, tc)
			if err != nil {
				t.Fatal(err)
			}
			wsEchoes(t, ws)
			w.blue.impl.cancelForwards([]link.ID{w.sessionID(t, cookie)})
			wsClosed(t, ws)
			waitOn(t, d.ended, "the service's side of the WebSocket ends")
		}},
	} {
		t.Run(c.what, func(t *testing.T) {
			w := startLife(t, nil)
			_, tok := w.makeLink(t, linkHost, link.DefaultOptions())
			c.run(t, w, w.confirm(t, linkHost, tok))
			if !logged(w.log, "requests ended: their session ended", "count=1") {
				t.Fatal("the ending is not logged")
			}
		})
	}
}
