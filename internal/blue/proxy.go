package blue

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// Blue's own answers (SPEC §11): each a short fixed text. Nothing a client or
// a service sent is ever put in an answer blue makes itself.
const (
	bodyMisdirected    = "misdirected request\n"
	bodyBadRequest     = "bad request\n"
	bodyNotAllowed     = "method not allowed\n"
	bodyRequestTimeout = "request timeout\n"
	bodyBadGateway     = "bad gateway\n"
	bodyGatewayTimeout = "gateway timeout\n"
	bodyClosing        = "service unavailable\n"
)

// The rules that blue's own answers apply, as the fixed words its log names
// them by.
const (
	ruleClosing     = "stopping"
	ruleMisdirected = "host is not the handshake's name"
	ruleUpgrade     = "upgrade is not a websocket's"
	ruleConnect     = "connect"
	ruleSlowBody    = "request body too slow"
	ruleUnreachable = "service cannot be reached"
	ruleBadAnswer   = "service answer refused"
	ruleServiceWait = "service did not answer in time"
	ruleBusy        = "too many requests in flight"
	// ruleSocket: the connection to a socket was refused by the walk of
	// its path or could not be made (socketDialer; the log gives the word).
	ruleSocket = "socket refused"
)

var (
	errNoPort = errors.New("blue: no service port for this request")
	// errUnreachable replaces every error of dialling a service, so that a
	// dial that timed out is never taken for a service that did not answer.
	errUnreachable = errors.New("blue: the service cannot be reached")
	// errSwitch refuses a service's 101 that does not answer a WebSocket
	// upgrade with a WebSocket.
	errSwitch = errors.New("blue: the service switched protocols unasked")
	// errSlowBody ends a request whose body is slower than the limit.
	errSlowBody = errors.New("blue: request body too slow")
	// errBodyEnded is what a read of a body returns once the request is over.
	errBodyEnded = errors.New("blue: request body read after the request ended")
)

// socketRefusal is the dial's error for a connection to a socket that was
// refused or could not be made (socketDialer): word is one of grant's fixed
// words.
type socketRefusal struct{ word string }

func (e *socketRefusal) Error() string { return "blue: the socket refused" }

// handler applies the request rules and forwards what passes.
type handler struct {
	p   *portal
	fwd *forwarder
	// conns is the tunnel's registry of browser connections.
	conns *browserConns

	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
}

func (h *handler) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	// Whatever is written for this request must be taken by the browser
	// within a stall limit (stallWriter): ownStall for blue's own answers,
	// WriteStall while a service's answer is forwarded (forward).
	sw := newStallWriter(rw, ownStallOf(h.fwd.lim.writeStall), h.fwd.now, h.fwd.after)
	defer sw.end()
	var w http.ResponseWriter = sw

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		h.fwd.refuse(w, r, names.Name{}, http.StatusServiceUnavailable, bodyClosing, ruleClosing)
		return
	}
	h.active.Add(1)
	h.mu.Unlock()
	defer h.active.Done()

	// Nothing here holds a place in MaxRequests: only forwarding does
	// (forward), so that a browser that does not take blue's own answers
	// cannot hold the machine's places with them.
	name, d, ok := h.p.route(r)
	if !ok {
		h.fwd.refuse(w, r, name, http.StatusMisdirectedRequest, bodyMisdirected, ruleMisdirected)
		return
	}
	up, code := requestShape(r.Method, r.ProtoMajor, r.ProtoMinor, r.Header)
	if code != 0 && d.mode.HasLink() {
		// Every answer blue gives by itself on a link name carries its own
		// headers (SPEC §6, "Before phase B is built", item 7).
		ownHeaders(w.Header())
	}
	switch code {
	case http.StatusMethodNotAllowed:
		h.fwd.refuse(w, r, name, code, bodyNotAllowed, ruleConnect)
		return
	case http.StatusBadRequest:
		h.fwd.refuse(w, r, name, code, bodyBadRequest, ruleUpgrade)
		return
	}
	// The destination is the one the request was routed by (view.lookup),
	// never the grant read again.
	t := target{port: d.port, socket: d.socket, name: name, websocket: up == upgradeWebSocket}
	// A link name's own paths and its sessions (SPEC §6). An open name's
	// traffic is untouched: there /.portalgun/ is a path like any other.
	// A connection given up to a WebSocket has been closed by the proxy
	// once serve returns, or has panicked to end its answer; the registry
	// forgets it.
	defer func() {
		if c, ok := connFrom(r.Context()); ok && h.conns != nil {
			h.conns.handlerDone(c)
		}
	}()
	// A name that takes keys (SPEC §6, "Proposed for phase K"): a request
	// whose request-target begins with a live key of the name is a
	// program's, judged by the key rules alone. Any other is refused with
	// the one fixed answer on a key name, and on a name with both ways in
	// judged by the rules for links, below, as is there a live key's request
	// outside its route or with a browser's cross-site marks (keyed).
	if d.mode.HasKey() {
		kr, handled := h.keyed(w, r, name, d)
		if handled {
			if kr == nil {
				return
			}
			// At most MaxKeyRequests by key in flight for the name (SPEC
			// §6, K-38), counted only now that the key is live and the
			// request within its route. The place is given back however
			// the request ends: answered, the client gone, the service
			// refused or unreachable, a panic (http.ErrAbortHandler).
			if !h.p.keyBusy.enter(name, h.fwd.lim.maxKeyRequests) {
				if d.mode.HasLink() {
					ownHeaders(w.Header())
					keyAnswerHeaders(w.Header())
				}
				h.keyBusy(w, name)
				return
			}
			defer h.p.keyBusy.leave(name)
			// The forward is recorded under its key first, then the key is
			// looked at again by the grant in force: a key that stops
			// between the two is either seen here or finds the forward
			// recorded when what it let through is cut (cutCredentials).
			ctx, cancel := context.WithCancelCause(r.Context())
			forget := h.p.holdKeyForward(name, kr.hash, cancel)
			defer func() { forget(); cancel(nil) }()
			if !h.p.keyUsable(name, kr.hash) {
				cancel(errCredentialsEnded)
			}
			r = r.WithContext(ctx)
			t.key = kr
			t.linkName = d.mode.HasLink()
			// Both ways in share one origin (SPEC §6, K-31): the service's
			// answer to a program is cleaned of blue's cookie and headers as
			// on a link name, its informational answers and trailers
			// included. On a name that takes keys alone the cleaning is the
			// same: nothing a service says there may pass for blue's.
			sw.informational = func(hd http.Header) { h.fwd.removeBlues(hd, name) }
			defer h.fwd.removeBlues(w.Header(), name)
			h.forward(sw, r, t)
			return
		}
		if !d.mode.HasLink() {
			h.noKey(w, name)
			return
		}
	}
	if d.mode.HasLink() {
		fw, ok := h.linkName(w, r, name, up == upgradeWebSocket)
		if !ok {
			return
		}
		defer fw.done()
		t.session = &fw.session
		r = fw.r
		// A service's informational answers (a 103), which the proxy writes
		// as they come without ModifyResponse, and its trailers, which are in
		// the header map once the proxy returns, are cleaned as its answer is
		// (SPEC §6).
		sw.informational = func(hd http.Header) { h.fwd.removeBlues(hd, name) }
		defer h.fwd.removeBlues(w.Header(), name)
	}
	h.forward(sw, r, t)
}

// forward forwards r to t, holding a place in the machine's MaxRequests
// from the moment blue decides to contact the service until the forwarding
// ends: a WebSocket's place is held until it closes, and every place is
// given back however the request ends, a panic (http.ErrAbortHandler)
// included. Over the limit, blue's fixed 503 is written, holding none. While
// the service's answer is forwarded the stall limit is WriteStall; an answer
// blue writes in the service's place (failed) gives the place back first and
// is written under ownStall.
func (h *handler) forward(sw *stallWriter, r *http.Request, t target) {
	if !h.p.admit.enter(h.fwd.lim.maxRequests) {
		h.p.admit.refused(h.fwd.log, h.fwd.now())
		ownAnswerHeaders(sw.Header(), t)
		fixed(sw, http.StatusServiceUnavailable, bodyClosing)
		return
	}
	var once sync.Once
	leave := func() { once.Do(h.p.admit.leave) }
	defer leave()
	sw.setStall(h.fwd.lim.writeStall)
	h.fwd.serve(sw, r, t, func() {
		leave()
		sw.setStall(ownStallOf(h.fwd.lim.writeStall))
	})
}

// ownAnswerHeaders are the header lines of an answer blue writes itself to
// a request bound for t: on a link name its own headers (SPEC §6, "Before
// phase B is built", item 7), and to a key's request the referrer policy
// (SPEC §6, K-30) and, on a name with both ways in, keyAnswerHeaders.
func ownAnswerHeaders(h http.Header, t target) {
	if t.session != nil || t.linkName {
		ownHeaders(h)
	}
	if t.key != nil {
		h.Set("Referrer-Policy", "no-referrer")
		if t.linkName {
			keyAnswerHeaders(h)
		}
	}
}

// requestShape is the rule for what a request may ask of blue (SPEC §11):
// CONNECT is refused with 405, in HTTP/1.1 and HTTP/2 alike, and so is the
// extended CONNECT of HTTP/2; an upgrade that is not a WebSocket's is refused
// with 400 (upgradeOf). It returns the upgrade asked for, and 0 or the status
// of the refusal.
func requestShape(method string, major, minor int, h http.Header) (upgrade, int) {
	if method == http.MethodConnect {
		return upgradeNone, http.StatusMethodNotAllowed
	}
	up := upgradeOf(method, major, minor, h)
	if up == upgradeRefused {
		return up, http.StatusBadRequest
	}
	return up, 0
}

// closeAndWait refuses further requests and waits for those under way.
func (h *handler) closeAndWait() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.active.Wait()
}

// route is the request rule (SPEC §5): the request's host (names.FromHost)
// must equal its connection's handshake name (names.FromHandshake), and
// what blue serves at this moment must still serve that name: the grant in
// force (view.lookup). A request for
// another name on the connection, even one under the same certificate, is
// refused with 421. It returns the handshake's name whenever it passed the
// name rules, and where it leads.
func (p *portal) route(r *http.Request) (names.Name, dest, bool) {
	if r.TLS == nil {
		return names.Name{}, dest{}, false
	}
	hs, err := names.FromHandshake(r.TLS.ServerName)
	if err != nil {
		return names.Name{}, dest{}, false
	}
	host, err := names.FromHost(r.Host)
	if err != nil || host != hs {
		return hs, dest{}, false
	}
	d, ok := p.currentView().lookup(hs)
	if !ok {
		return hs, dest{}, false
	}
	return hs, d, true
}

func fixed(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

// removedRequestHeader is the rule for the request headers blue removes
// (SPEC §6, §10, §11): with the name put in lower case and each "_" read as
// "-", "forwarded", "x-real-ip", and every name that begins "x-forwarded-" or
// "x-portalgun-".
func removedRequestHeader(name string) bool {
	n := headerRuleName(name)
	return n == "forwarded" || n == "x-real-ip" ||
		strings.HasPrefix(n, "x-forwarded-") || strings.HasPrefix(n, "x-portalgun-")
}

// headerRuleName is a request header's name as the rules on removing
// headers read it: in lower case, each "_" read as "-".
func headerRuleName(name string) string {
	return strings.ReplaceAll(strings.ToLower(name), "_", "-")
}

// removedKeyRequestHeader is the rule for the request headers blue removes
// from a key's request (SPEC §6, "Proposed for phase K": a narrow route
// forwards nothing but its one path and the methods it allows): those of
// removedRequestHeader, and those by which common frameworks take another
// method or another path than the request's, read as removedRequestHeader
// reads names. X-Forwarded-Method, -Uri, -Path and -Prefix are among the
// "x-forwarded-" names already.
func removedKeyRequestHeader(name string) bool {
	if removedRequestHeader(name) {
		return true
	}
	switch headerRuleName(name) {
	case "x-http-method-override", "x-http-method", "x-method-override",
		"x-original-url", "x-rewrite-url", "x-original-method":
		return true
	}
	return false
}

// upgrade is what a request asks for by its Upgrade header.
type upgrade int

const (
	upgradeNone upgrade = iota
	upgradeWebSocket
	upgradeRefused
)

// upgradeOf is the rule for upgrades (SPEC §10, §11): a request with no
// Upgrade header asks for none; one with an Upgrade header is a WebSocket's
// if it is a GET over HTTP/1.1 whose Upgrade header is the one token
// "websocket", in any case, and whose Connection header names "upgrade";
// any other is refused.
func upgradeOf(method string, major, minor int, h http.Header) upgrade {
	vals, ok := h["Upgrade"]
	if !ok {
		return upgradeNone
	}
	if method != http.MethodGet || major != 1 || minor != 1 || len(vals) != 1 ||
		!asciiFold(strings.Trim(vals[0], " \t"), "websocket") || !hasToken(h["Connection"], "upgrade") {
		return upgradeRefused
	}
	return upgradeWebSocket
}

// isWebSocketAnswer reports whether a service's 101 switches to WebSocket:
// its Upgrade header is the one token "websocket" and its Connection header
// names "upgrade".
func isWebSocketAnswer(h http.Header) bool {
	vals := h["Upgrade"]
	return len(vals) == 1 && asciiFold(strings.Trim(vals[0], " \t"), "websocket") && hasToken(h["Connection"], "upgrade")
}

// asciiFold reports whether a and b are equal when ASCII letters are put in
// lower case; other bytes, and so every non-ASCII letter, must be equal.
func asciiFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// hasToken reports whether one of the comma-separated lists in vals holds
// token, ASCII letters in any case.
func hasToken(vals []string, token string) bool {
	for _, v := range vals {
		for t := range strings.SplitSeq(v, ",") {
			if asciiFold(strings.Trim(t, " \t"), token) {
				return true
			}
		}
	}
	return false
}

// visitor returns the address to forward as X-Forwarded-For: the browser's
// address that red gave at the start of the stream, without its port, in its
// canonical form (an IPv4 address mapped into IPv6 as plain IPv4). remote is
// the request's RemoteAddr, which is the stream's RemoteAddr, which the
// tunnel sets from red's opening line.
func visitor(remote string) (string, bool) {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil || !ap.Addr().IsValid() {
		return "", false
	}
	return ap.Addr().Unmap().WithZone("").String(), true
}

// forwarder sends requests to services on 127.0.0.1, by plain HTTP.
type forwarder struct {
	proxy *httputil.ReverseProxy
	log   *slog.Logger
	lim   limits
	// now is the machine's clock, which the network's deadlines run on.
	now func() time.Time
	// after runs a function once a time has passed, by the same clock.
	after afterFunc
	// connectWait is how long the opening of a connection to a port may
	// take; zero means defaultConnectWait.
	connectWait time.Duration
	// sockets opens and judges each connection to a socket (socketDialer).
	// Its zero value refuses every one.
	sockets socketDialer
	// socketRefused, if set, is told of each request whose socket refused,
	// after it is answered (portal.socketRefused: the gated log line).
	socketRefused func(name names.Name, word string)
	// portRecord, if set, is told of the word of each connection to a port
	// (portal.recordPort).
	portRecord func(port int, word string)
}

// target is where a request that passed the rules goes.
type target struct {
	// port or socket: where the request goes, exactly one set.
	port      int
	socket    string
	name      names.Name
	websocket bool
	// session is the live session a request on a link name came with, or
	// nil on an open name.
	session *link.Session
	// key is the live key a program's request came with, and what of its
	// request-target is forwarded, or nil.
	key *keyRequest
	// linkName says the name has link among its ways in: blue's own
	// answers carry its headers (ownHeaders), a program's included.
	linkName bool
}

// exchange is one forwarded request, carried in its context from serve to
// the proxy's hooks and its transport's dialer.
type exchange struct {
	target
	w     http.ResponseWriter
	meter *bodyMeter // nil without a body to meter
	// answered is set once blue has made an answer of its own, and logged it.
	answered bool
	// own, if set, is called before blue writes an answer in the service's
	// place (failed): it gives back the request's place in MaxRequests and
	// puts the answer under ownStall (handler.forward).
	own func()
}

type exchangeKey struct{}

func exchangeFrom(ctx context.Context) *exchange {
	ex, _ := ctx.Value(exchangeKey{}).(*exchange)
	return ex
}

func portFrom(ctx context.Context) (int, bool) {
	ex := exchangeFrom(ctx)
	if ex == nil {
		return 0, false
	}
	return ex.port, ex.port >= 1 && ex.port <= 65535
}

func loopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func newForwarder(lg *slog.Logger, lim limits, now func() time.Time, after afterFunc) *forwarder {
	f := &forwarder{log: lg, lim: lim, now: now, after: after}
	t := &http.Transport{
		Proxy: nil, // never a proxy from the environment
		// The address handed in is ignored: blue dials the literal
		// loopback address and the entry's port, never a name.
		//
		// A socket's path is walked and judged here, inside the dial, and a
		// connection is opened within its own limit (two seconds; the
		// transport does not cancel a dial when the request goes, so the
		// request's context cannot be relied on). The transport writes
		// nothing on a connection before its dial returns, and upstream is
		// plain HTTP/1.1, with no preface. That this judges every request
		// rests on DisableKeepAlives below: a connection is dialled for one
		// request and never handed to another, and the transport retries a
		// request only on a reused connection, which there never is
		// (TestForwarderKeepsNoConnection).
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if ex := exchangeFrom(ctx); ex != nil && ex.socket != "" {
				// The socket's path is walked first (socketDialer.open).
				c, word := f.sockets.open(ctx, ex.socket)
				if c == nil {
					return nil, &socketRefusal{word: word}
				}
				return c, nil
			}
			port, ok := portFrom(ctx)
			if !ok {
				return nil, errNoPort
			}
			c, word := f.dialPort(ctx, port)
			if f.portRecord != nil {
				f.portRecord(port, word)
			}
			if c != nil {
				return c, nil
			}
			return nil, errUnreachable
		},
		// Pass bodies through as the service sent them.
		DisableCompression: true,
		// No connection to a service is ever used for a second request: each
		// forwarded request is sent on a connection of its own, with
		// "Connection: close", and the connection is closed after the answer.
		// A service that leaves a body unread (a GET's, which blue forwards)
		// would otherwise parse it as a request blue never saw, with headers
		// only blue may set, and its answer would go to whichever visitor's
		// request next rode that connection, on any name of the port. With
		// no connection kept idle, the transport also never reads a service's
		// bytes while no request awaits them. A WebSocket's connection is its
		// own already.
		DisableKeepAlives: true,
		// How long a service may take to begin its answer once the request
		// is sent (SPEC §11); then the round trip ends with a timeout error.
		ResponseHeaderTimeout: lim.serviceWait,
		// A service's answer may hold no more header than a request may:
		// the standard library's own limit is 10 MiB for each answer, and
		// a hundred streams of that would pass blue's memory limit.
		MaxResponseHeaderBytes: int64(lim.maxHeaderBytes),
	}
	f.proxy = &httputil.ReverseProxy{
		Rewrite:        rewrite,
		Transport:      t,
		FlushInterval:  -1,
		ErrorLog:       log.New(io.Discard, "", 0),
		ModifyResponse: f.modifyResponse,
		ErrorHandler:   f.failed,
	}
	return f
}

// rewrite builds the request to the service. It runs after the proxy has
// removed the hop-by-hop headers, those the client named in Connection among
// them, so nothing a client names there can undo what it does.
func rewrite(pr *httputil.ProxyRequest) {
	port, ok := portFrom(pr.In.Context())
	if !ok {
		// The dialer refuses too; this keeps the URL from naming anything.
		port = 0
	}
	pr.Out.URL.Scheme = "http"
	// For a socket the port is 0: the URL's host names nothing that is
	// dialled, and the Host forwarded is set below.
	pr.Out.URL.Host = loopback(port)
	// The proxy re-encodes a query it finds unparsable, which can drop
	// parameters; blue reads no query, and passes it as it came.
	pr.Out.URL.RawQuery = pr.In.URL.RawQuery
	// The host forwarded is the one the request rule checked: the Host of
	// HTTP/1.1, the authority of HTTP/2. A separate host field that an
	// HTTP/2 request carries beside its authority is discarded.
	pr.Out.Host = pr.In.Host
	delete(pr.Out.Header, "Host")
	// A key's request loses as well the headers that would ask the service
	// for another method or path than its route's; an open or a link name's
	// request keeps them.
	removed := removedRequestHeader
	if ex := exchangeFrom(pr.In.Context()); ex != nil && ex.key != nil {
		removed = removedKeyRequestHeader
	}
	for k := range pr.Out.Header {
		if removed(k) {
			delete(pr.Out.Header, k)
		}
	}
	// A request's trailers, announced in HTTP/1.1 or HTTP/2, lose the same
	// names. Their values never reach the service (the proxy sends the
	// trailers of its copy of the request, made before the body, and so the
	// trailers, were read), but the names announced would.
	for k := range pr.Out.Trailer {
		if removed(k) {
			delete(pr.Out.Trailer, k)
		}
	}
	// What blue sets, and nothing else (SPEC §11).
	if v, ok := visitor(pr.In.RemoteAddr); ok {
		pr.Out.Header.Set("X-Forwarded-For", v)
	}
	pr.Out.Header.Set("X-Forwarded-Proto", "https")
	// A program's request (SPEC §6, "Proposed for phase K"): the path sent
	// is the route's, exactly as it was compared, and nothing taken from
	// the request-target's decoded form; the raw query as it came; the key
	// itself never. Opaque carries the path's bytes to the request line
	// unescaped. Referer, which may hold the address and so the key, is
	// removed; the key's identifier and payload are set by blue alone,
	// after every x-portalgun- header the client sent was removed above.
	if ex := exchangeFrom(pr.In.Context()); ex != nil && ex.key != nil {
		pr.Out.URL.Path = ex.key.path
		pr.Out.URL.RawPath = ""
		pr.Out.URL.Opaque = ex.key.path
		pr.Out.URL.RawQuery = ex.key.rawQuery
		delete(pr.Out.Header, "Referer")
		pr.Out.Header.Set(headerKey, ex.key.key.ID)
		pr.Out.Header.Set(headerPayload, ex.key.key.Payload)
		// Blue's session cookie is removed, as from a link name's
		// request, every other cookie passing as it came (SPEC §6, K-31):
		// on a name with both ways in a client may hold a session too.
		if c := link.WithoutSession(pr.Out.Header["Cookie"]); c != nil {
			pr.Out.Header["Cookie"] = c
		} else {
			delete(pr.Out.Header, "Cookie")
		}
	}
	// On a link name, the three headers of SPEC §6, set by blue alone after
	// every x-portalgun- header the client sent was removed above. The
	// payload's header is always sent, empty if there is none.
	if ex := exchangeFrom(pr.In.Context()); ex != nil && ex.session != nil {
		pr.Out.Header.Set(headerLink, string(ex.session.Link))
		pr.Out.Header.Set(headerPayload, ex.session.Payload)
		pr.Out.Header.Set(headerSession, string(ex.session.ID))
		// The session cookie is blue's alone: the service never sees it.
		// Every other cookie passes as it came (SPEC §6).
		if c := link.WithoutSession(pr.Out.Header["Cookie"]); c != nil {
			pr.Out.Header["Cookie"] = c
		} else {
			delete(pr.Out.Header, "Cookie")
		}
	}
}

// modifyResponse sees a service's answer before anything of it is written.
func (f *forwarder) modifyResponse(res *http.Response) error {
	ex := exchangeFrom(res.Request.Context())
	if ex == nil {
		return errNoPort
	}
	// A 101 gives the service the connection: only a WebSocket's answer to a
	// WebSocket upgrade may have it.
	if res.StatusCode == http.StatusSwitchingProtocols && (!ex.websocket || !isWebSocketAnswer(res.Header)) {
		return errSwitch
	}
	// On a link name, a 101 included.
	if ex.session != nil {
		f.linkAnswer(res.Header, ex.name)
	}
	// A program's request: the client is asked not to send the address,
	// which holds the key, on to anyone (SPEC §6, K-30).
	if ex.key != nil {
		// Cleaned as on a link name (SPEC §6, K-31), a 101 included.
		f.removeBlues(res.Header, ex.name)
		res.Header.Set("Referrer-Policy", "no-referrer")
		// On a name with both ways in the answer is served in the origin
		// of the browsers' sessions: if a browser ever renders it, it has
		// no origin and no page may frame it.
		if ex.linkName {
			keyAnswerHeaders(res.Header)
		}
	}
	// An answer the service sent without a content type goes without one:
	// a nil value keeps the server from guessing one from the body. (Date is
	// still added when the service sent none; that is the server's, and
	// alters nothing the service said.)
	if _, ok := res.Header["Content-Type"]; !ok {
		ex.w.Header()["Content-Type"] = nil
	}
	return nil
}

// The fixed words by which the log names what blue changed in a service's
// answer on a link name.
const (
	ruleServiceCookie = "service set a cookie of blue's"
	ruleServiceAnswer = "service sent X-Portalgun-Answer"
)

// framePolicy is the content policy line blue adds to every answer of a
// service on a link name: only the name's own pages may frame it (SPEC §6,
// "Before phase B is built", item 7).
const framePolicy = "frame-ancestors 'self'"

// linkAnswer is what blue does to a service's answer on a link name, a
// WebSocket's 101 included (SPEC §6): what removeBlues removes, and one
// line of framePolicy added beside whatever content policy the service
// sent, never in its place: a browser applies every policy it is given, so
// the line can only narrow.
func (f *forwarder) linkAnswer(h http.Header, name names.Name) {
	f.removeBlues(h, name)
	h.Add("Content-Security-Policy", framePolicy)
}

// removeBlues removes from a service's header lines on a link name, those
// of an answer, of an informational answer or of trailers, what only blue
// may send (SPEC §6). Every Set-Cookie line that would set a cookie of
// blue's (link.SetsBlueCookie) is removed, and every other kept, in its
// order. X-Portalgun-Answer is removed, in any case, so that a script can
// trust it to be blue's. A trailer the server holds under http.TrailerPrefix
// is judged by the name after the prefix. A removal is logged by its rule's
// fixed word, never with the line.
func (f *forwarder) removeBlues(h http.Header, name names.Name) {
	for k, lines := range h {
		base := k
		if len(k) > len(http.TrailerPrefix) && asciiFold(k[:len(http.TrailerPrefix)], http.TrailerPrefix) {
			base = k[len(http.TrailerPrefix):]
		}
		switch {
		case asciiFold(base, "Set-Cookie"):
			kept := make([]string, 0, len(lines))
			for _, l := range lines {
				if !link.SetsBlueCookie(l) {
					kept = append(kept, l)
				}
			}
			if removed := len(lines) - len(kept); removed > 0 {
				f.log.Warn("service answer changed", "name", name.String(), "rule", ruleServiceCookie, "lines", removed)
				if len(kept) == 0 {
					delete(h, k)
				} else {
					h[k] = kept
				}
			}
		case asciiFold(base, headerAnswer):
			delete(h, k)
			f.log.Info("service answer changed", "name", name.String(), "rule", ruleServiceAnswer)
		}
	}
}

// failed answers a request that could not be forwarded, or whose answer was
// refused, before anything of an answer was written.
func (f *forwarder) failed(w http.ResponseWriter, r *http.Request, err error) {
	ex := exchangeFrom(r.Context())
	if ex == nil {
		fixed(w, http.StatusBadGateway, bodyBadGateway)
		return
	}
	// The forwarding is over: what is written now is blue's own, and holds
	// no place in MaxRequests.
	if ex.own != nil {
		ex.own()
	}
	// On a link name, an answer in the service's place is blue's own and
	// carries its headers (SPEC §6, "Before phase B is built", item 7).
	// Nothing of the service's answer has been put in w's header.
	ownAnswerHeaders(w.Header(), ex.target)
	switch {
	case ex.meter != nil && ex.meter.broke():
		ex.answered = true
		f.refuse(w, r, ex.name, http.StatusRequestTimeout, bodyRequestTimeout, ruleSlowBody)
	case errors.Is(context.Cause(r.Context()), errSessionEnded), errors.Is(context.Cause(r.Context()), errCredentialsEnded):
		// The request's session ended, or its credential can no longer be
		// used, while it waited for the service: it gets no answer at all. A handler that returned having written
		// nothing would be answered 200 by the server; this ends the stream
		// (HTTP/2) or the connection (HTTP/1.1) instead.
		panic(http.ErrAbortHandler)
	case r.Context().Err() != nil:
		// The client has gone: there is nobody to answer.
	case errors.As(err, new(*socketRefusal)):
		var ref *socketRefusal
		errors.As(err, &ref)
		f.refuse(w, r, ex.name, http.StatusBadGateway, bodyBadGateway, ruleSocket)
		if f.socketRefused != nil {
			f.socketRefused(ex.name, ref.word)
		}
	case isServiceWait(err):
		f.refuse(w, r, ex.name, http.StatusGatewayTimeout, bodyGatewayTimeout, ruleServiceWait)
	case errors.Is(err, errUnreachable), errors.Is(err, errNoPort):
		f.refuse(w, r, ex.name, http.StatusBadGateway, bodyBadGateway, ruleUnreachable)
	default:
		f.refuse(w, r, ex.name, http.StatusBadGateway, bodyBadGateway, ruleBadAnswer)
	}
}

// isServiceWait reports whether a round trip ended because the service did
// not begin its answer within ServiceWait: the transport's timeout error.
// Dial errors are replaced by errUnreachable, which is no timeout, and no
// other deadline is set on the round trip.
func isServiceWait(err error) bool {
	if errors.Is(err, errUnreachable) {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// refuse writes one of blue's own answers and logs it: the name only if it
// passed the name rules, and the rule's fixed word; nothing of the request.
// A refusal over HTTP/1 for a body too slow closes the connection; over
// HTTP/2 the stream ends with the answer (a Connection header there would
// close every other stream of the connection too).
func (f *forwarder) refuse(w http.ResponseWriter, r *http.Request, name names.Name, code int, body, rule string) {
	f.logAnswer(name, code, rule)
	if code == http.StatusRequestTimeout && r.ProtoMajor == 1 {
		w.Header().Set("Connection", "close")
	}
	fixed(w, code, body)
}

func (f *forwarder) logAnswer(name names.Name, code int, rule string) {
	if name.IsZero() {
		f.log.Info("request answered by blue", "status", code, "rule", rule)
		return
	}
	f.log.Info("request answered by blue", "name", name.String(), "status", code, "rule", rule)
}

// serve forwards r. w is the request's stallWriter; own, if not nil, is
// called before an answer of blue's is written in the service's place.
func (f *forwarder) serve(w http.ResponseWriter, r *http.Request, t target, own func()) {
	ex := &exchange{target: t, w: w, own: own}
	out := r.WithContext(context.WithValue(r.Context(), exchangeKey{}, ex))
	// After an upgrade there is no request body rule; an upgrade request's
	// body is not metered, so that no read deadline of blue's is left on a
	// connection the service then talks over.
	if !t.websocket && r.Body != nil && r.Body != http.NoBody {
		ex.meter = newBodyMeter(r.Body, r.ContentLength, http.NewResponseController(w), f.lim, f.now, f.after)
		out.Body = ex.meter
	}
	defer func() {
		if ex.meter == nil {
			return
		}
		// Runs as well when the proxy ends a response under way by panicking
		// (http.ErrAbortHandler), which closes the HTTP/1 connection or
		// resets the HTTP/2 stream.
		if ex.meter.finish() && !ex.answered {
			f.logAnswer(t.name, http.StatusRequestTimeout, ruleSlowBody)
		}
	}()
	f.proxy.ServeHTTP(w, out)
}

// defaultConnectWait is how long the opening of a connection to a service
// may take when nothing else is given.
const defaultConnectWait = 2 * time.Second

// dialPort connects to 127.0.0.1:port within the forwarder's connectWait
// (its own limit, whatever ctx allows: a dial the caller cannot cancel is
// still bounded) and asks nothing of who listens (N-27). It returns the
// connection and grant.WordOK, or nil and the word of the failure:
// grant.WordNothingListening (refused), grant.WordTimedOut or
// grant.WordFailed.
func (f *forwarder) dialPort(ctx context.Context, port int) (net.Conn, string) {
	wait := f.connectWait
	if wait <= 0 {
		wait = defaultConnectWait
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	c, err := dialLoopback(dctx, port)
	switch {
	case err == nil:
		return c, grant.WordOK
	case errors.Is(err, syscall.ECONNREFUSED):
		return nil, grant.WordNothingListening
	case errors.Is(err, context.DeadlineExceeded) || dctx.Err() != nil:
		return nil, grant.WordTimedOut
	}
	return nil, grant.WordFailed
}

// dialLoopback connects to 127.0.0.1:port, as the forwarder does.
func dialLoopback(ctx context.Context, port int) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", loopback(port))
}

// machineAfter runs f once d has passed on the machine's clock.
func machineAfter(d time.Duration, f func()) func() bool {
	return time.AfterFunc(d, f).Stop
}
