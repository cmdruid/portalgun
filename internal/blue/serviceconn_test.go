package blue

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// naiveService is an HTTP/1.1 service written as many small ones are: it
// reads a request's line and headers, never the body of a GET or HEAD, and
// reads the body of any other method by its Content-Length. It answers each
// request in turn on its connection, and keeps reading the connection for
// another request unless the request said "Connection: close", after whose
// answer it closes the connection. It honours Connection: close and nothing
// else that would keep it safe.
//
// Each request that arrives is recorded as soon as it is parsed. A request
// whose path begins /held waits, before it is answered, until the test
// releases that path. Every answer says the path it answers, and the
// payload the request came with.
type naiveService struct {
	t  *testing.T
	ln net.Listener

	mu       sync.Mutex
	conns    int
	arrived  []naiveRequest
	closed   map[int]bool
	released map[string]chan struct{}
	open     []net.Conn
}

type naiveRequest struct {
	conn    int
	path    string
	close   bool   // the request said Connection: close
	payload string // its X-Portalgun-Payload, if any
}

func startNaive(t *testing.T) (*naiveService, int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &naiveService{t: t, ln: ln, closed: map[int]bool{}, released: map[string]chan struct{}{}}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		ln.Close()
		s.releaseAll()
		s.mu.Lock()
		for _, c := range s.open {
			c.Close()
		}
		s.mu.Unlock()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			n := s.conns
			s.open = append(s.open, c)
			s.mu.Unlock()
			wg.Go(func() { s.serve(c, n) })
		}
	})
	return s, ln.Addr().(*net.TCPAddr).Port
}

func (s *naiveService) gate(path string) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	ch, ok := s.released[path]
	if !ok {
		ch = make(chan struct{})
		s.released[path] = ch
	}
	return ch
}

// release lets the held request of path be answered.
func (s *naiveService) release(path string) {
	ch := s.gate(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func (s *naiveService) releaseAll() {
	s.mu.Lock()
	var paths []string
	for p := range s.released {
		paths = append(paths, p)
	}
	s.mu.Unlock()
	for _, p := range paths {
		s.release(p)
	}
}

// serve reads requests on one connection as they come, ahead of their
// answers, as a server that pipelines does, and answers them in order.
func (s *naiveService) serve(c net.Conn, n int) {
	queue := make(chan naiveRequest, 64)
	go s.read(c, n, queue)
	defer func() {
		c.Close()
		s.mu.Lock()
		s.closed[n] = true
		s.mu.Unlock()
	}()
	for req := range queue {
		if strings.HasPrefix(req.path, "/held") {
			<-s.gate(req.path)
		}
		body := "answer for " + req.path + " payload=" + req.payload + "\n"
		if _, err := fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body); err != nil {
			return
		}
		if req.close {
			return
		}
	}
}

// read parses the requests of one connection into queue, and stops after
// one that said Connection: close.
func (s *naiveService) read(c net.Conn, n int, queue chan<- naiveRequest) {
	defer close(queue)
	br := bufio.NewReader(c)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			return
		}
		req := naiveRequest{conn: n, path: f[1]}
		length := 0
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				return
			}
			h = strings.TrimRight(h, "\r\n")
			if h == "" {
				break
			}
			k, v, _ := strings.Cut(h, ":")
			v = strings.TrimSpace(v)
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "content-length":
				length, _ = strconv.Atoi(v)
			case "connection":
				req.close = hasToken([]string{v}, "close")
			case "x-portalgun-payload":
				req.payload = v
			}
		}
		if f[0] != "GET" && f[0] != "HEAD" {
			if _, err := io.CopyN(io.Discard, br, int64(length)); err != nil {
				return
			}
		}
		s.mu.Lock()
		s.arrived = append(s.arrived, req)
		s.mu.Unlock()
		queue <- req
		if req.close {
			return
		}
	}
}

// requests returns what has arrived so far.
func (s *naiveService) requests() []naiveRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]naiveRequest(nil), s.arrived...)
}

func (s *naiveService) has(path string) bool {
	for _, r := range s.requests() {
		if r.path == path {
			return true
		}
	}
	return false
}

func (s *naiveService) connOf(path string) (int, bool) {
	for _, r := range s.requests() {
		if r.path == path {
			return r.conn, true
		}
	}
	return 0, false
}

func (s *naiveService) isClosed(conn int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed[conn]
}

// smuggled is a whole request, with headers only blue may set, sent as the
// body of a GET.
func smuggled(path string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: " + linkHost + "\r\n" +
		"X-Portalgun-Link: 00000000000000000000000000000000\r\n" +
		"X-Portalgun-Session: 11111111111111111111111111111111\r\n" +
		"X-Portalgun-Payload: role=admin\r\n\r\n"
}

// getWithBody sends GET path with body on c and returns the answer's body.
func getWithBody(t *testing.T, c *http.Client, host, path, body string, cookie string) string {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest("GET", "https://"+host+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if cookie != "" {
		req.Header.Set("Cookie", link.CookieName+"="+cookie)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Errorf("GET %s: %v", path, err)
		return ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Errorf("GET %s: %v", path, err)
	}
	return string(b)
}

// Proves SPEC §6: blue sets the X-Portalgun- headers and nobody else can,
// and each visitor's answer is its own: a request smuggled to the service
// inside a GET's body never reaches a service that honours "Connection:
// close", a visitor's request after it gets its own answer, and the
// attacker's next request never gets another visitor's answer. Blue gives
// each forwarded request a connection to the service of its own. Over
// HTTP/1.1 and HTTP/2 from the browser's side.
func TestNoSmugglingThroughAGETBody(t *testing.T) {
	for _, proto := range protocols {
		t.Run(proto.name, func(t *testing.T) {
			svc, port := startNaive(t)
			f := startFixture(t, fixtureOpts{config: func(c *Config) { c.OwnUID = selfUID }})
			f.sendGrant(static(linkHost, grant.AccessRestricted, port), static(openHost, grant.AccessOpen, port))
			f.waitServing(linkHost, openHost)
			o := link.DefaultOptions()
			o.Payload = "victim"
			_, tok := f.makeLink(t, linkHost, o)
			victim := f.confirm(t, linkHost, tok)
			attacker := f.client(openHost, proto.h2)
			visitor := f.client(linkHost, proto.h2)

			// The attacker, with no session, on the open name of the same port.
			if got := getWithBody(t, attacker, openHost, "/a", smuggled("/held-inner"), ""); got != "answer for /a payload=\n" {
				t.Errorf("the attacker's own request: %q", got)
			}
			// The service has either parsed what followed /a on its connection,
			// or closed that connection as /a asked it to.
			testutil.Eventually(t, within, "the service is done with /a", func() bool {
				c, ok := svc.connOf("/a")
				return ok && (svc.isClosed(c) || svc.has("/held-inner"))
			})
			inner := svc.has("/held-inner")
			if inner {
				t.Errorf("the service processed a request smuggled in a GET's body")
			}

			// A visitor of the link name.
			got := make(chan string, 1)
			go func() { got <- getWithBody(t, visitor, linkHost, "/held-victim", "", victim) }()
			testutil.Eventually(t, within, "the visitor's request arrived", func() bool { return svc.has("/held-victim") })
			svc.release("/held-inner")
			var visitorGot string
			if inner {
				// The smuggled answer, if it took, goes to the visitor now.
				visitorGot = <-got
			}
			// The attacker asks again while the visitor's answer is held.
			attackerGot := make(chan string, 1)
			go func() { attackerGot <- getWithBody(t, attacker, openHost, "/next", "", "") }()
			testutil.Eventually(t, within, "the attacker's next request arrived", func() bool { return svc.has("/next") })
			svc.release("/held-victim")
			if !inner {
				visitorGot = <-got
			}
			if want := "answer for /held-victim payload=victim\n"; visitorGot != want {
				t.Errorf("the visitor got %q; want %q", visitorGot, want)
			}
			if a, want := <-attackerGot, "answer for /next payload=\n"; a != want {
				t.Errorf("the attacker's next request got %q; want %q", a, want)
			}
		})
	}
}

// Proves SPEC §6: no two forwarded requests share a connection to the
// service: each is sent with "Connection: close" on a connection of its own,
// even two requests on one browser connection, of one session.
func TestEachRequestItsOwnServiceConnection(t *testing.T) {
	for _, host := range []string{openHost, linkHost} {
		t.Run(host, func(t *testing.T) {
			svc, port := startNaive(t)
			f := startFixture(t, fixtureOpts{config: func(c *Config) { c.OwnUID = selfUID }})
			f.sendGrant(static(linkHost, grant.AccessRestricted, port), static(openHost, grant.AccessOpen, port))
			f.waitServing(linkHost, openHost)
			var cookies []string
			if host == linkHost {
				_, tok := f.makeLink(t, linkHost, link.DefaultOptions())
				cookies = append(cookies, f.confirm(t, linkHost, tok))
			}
			rc := f.rawTo(t, host)
			for _, p := range []string{"/one", "/two"} {
				rc.write(request("GET", host, p, "", cookies...))
				if resp, body := rc.response("GET"); resp.StatusCode != http.StatusOK || !strings.HasPrefix(body, "answer for "+p) {
					t.Fatalf("%s: %d %q", p, resp.StatusCode, body)
				}
			}
			rs := svc.requests()
			if len(rs) != 2 {
				t.Fatalf("the service saw %d requests; want 2", len(rs))
			}
			for _, r := range rs {
				if !r.close {
					t.Errorf("%s came without Connection: close", r.path)
				}
			}
			if rs[0].conn == rs[1].conn {
				t.Errorf("two requests shared one connection to the service")
			}
		})
	}
}

// servicePair is a connected pair of Unix stream sockets: blue's end and the
// service's.
func servicePair(t *testing.T) (blueEnd, svc net.Conn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn := func(fd int) net.Conn {
		f := os.NewFile(uintptr(fd), "pair")
		defer f.Close()
		c, err := net.FileConn(f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	return conn(fds[0]), conn(fds[1])
}

// Proves SPEC §4: a service that answers a request before reading its body,
// and closes the connection, has its answer forwarded: blue's write of the
// rest of the body to the closed connection does not end the exchange, and
// the answer the service sent is read (the transport otherwise gave up with
// the write error, and the visitor got 502 in place of the answer, about one
// request in 4000 on a socket).
func TestAnswerAfterServiceClosed(t *testing.T) {
	const answer = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nearly"
	// As it was: the write fails once the service has gone.
	raw, svc := servicePair(t)
	_, _ = io.WriteString(svc, answer)
	svc.Close()
	if _, err := raw.Write([]byte("hello")); !errors.Is(err, syscall.EPIPE) {
		t.Fatalf("a write to a closed service: %v; want EPIPE", err)
	}
	blueEnd, svc := servicePair(t)
	_, _ = io.WriteString(svc, answer)
	svc.Close()
	c := answerAfterClose(blueEnd, &exchange{})
	for i := 0; i < 2; i++ {
		if n, err := c.Write([]byte("hello")); n != 5 || err != nil {
			t.Fatalf("write %d to a closed service: %d %v", i, n, err)
		}
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || string(b) != "early" {
		t.Fatalf("the answer: %d %q %v", resp.StatusCode, b, err)
	}
	// A WebSocket's connection is left as it is.
	ws, _ := servicePair(t)
	if answerAfterClose(ws, &exchange{target: target{websocket: true}}) != ws {
		t.Fatal("a WebSocket's connection was wrapped")
	}
}
