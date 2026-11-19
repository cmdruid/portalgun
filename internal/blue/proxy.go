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
	"sync/atomic"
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
	// An HTTP/1.1 body that blue's own answer leaves unread is ended by it
	// (unreadBody), so that no answer of blue's leaves the connection held.
	if r.ProtoMajor == 1 && r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody {
		ub := &unreadBody{ReadCloser: r.Body, rc: sw.rc}
		r = r.WithContext(r.Context())
		r.Body = ub
		sw.unread = ub
	}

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
	restricted := d.restricted()
	up, code := requestShape(r.Method, r.ProtoMajor, r.ProtoMinor, r.Header)
	if code != 0 && restricted {
		// Every answer blue gives by itself on a restricted portal carries
		// its own headers (SPEC §6, "Before phase B is built", item 7).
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
	t := target{port: d.port, socket: d.socket, name: name, websocket: up == upgradeWebSocket, restricted: restricted}
	// A connection given up to a WebSocket has been closed by the proxy
	// once serve returns, or has panicked to end its answer; the registry
	// forgets it.
	defer func() {
		if c, ok := connFrom(r.Context()); ok && h.conns != nil {
			h.conns.handlerDone(c)
		}
	}()
	if !restricted {
		// An open portal (SPEC §6, "Proposed for phase O", O-9): every
		// request is forwarded, /.portalgun/ included, within the portal's
		// route if it has one. No credential is judged; Authorization passes
		// as it came. The answer is cleaned as every answer is (forward).
		if h.routed(sw, r, name, d, &t) {
			h.forward(sw, r, t)
		}
		return
	}
	// A restricted portal (SPEC §6, "Proposed for phase O", O-2, O-4): the
	// order of the four steps.
	//
	// 1. A path under /.portalgun/ is blue's own, whatever Authorization
	// holds: the rule on requests other pages cause, then blue's answer.
	if isOwnPath(r.URL.Path) {
		h.ownPath(w, r, name, up == upgradeWebSocket)
		return
	}
	// 2. A valid bearer token: forwarded, the rule on requests other pages
	// cause not applied. A token that is malformed, unlisted or ended is no
	// credential: the request goes on as if it had none.
	if kr, ok := bearerKey(r.Header["Authorization"], d, h.p.timeNow().Unix()); ok {
		h.serveKey(sw, r, name, d, t, kr)
		return
	}
	// 3. A live session: the rule on requests other pages cause, then
	// forwarded. 4. Anything else: blue's 401.
	fw, ok := h.sessionRequest(w, r, name, d, &t)
	if !ok {
		return
	}
	defer fw.done()
	t.session = &fw.session
	h.forward(sw, fw.r, t)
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
	// The body is forwarded: the slow-body rule is what bounds it now.
	sw.unread = nil
	// A service's informational answers (a 103), which the proxy writes as
	// they come without ModifyResponse, and its trailers, which are in the
	// header map once the proxy returns, are cleaned as its answer is, on
	// every portal (SPEC §6): nothing a service says may pass for blue's.
	sw.informational = func(hd http.Header) { h.fwd.removeBlues(hd, t.name) }
	defer h.fwd.removeBlues(sw.Header(), t.name)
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
// a request bound for t: on a restricted portal its own headers (SPEC §6,
// "Before phase B is built", item 7), whatever the request's credential;
// on an open portal none.
func ownAnswerHeaders(h http.Header, t target) {
	if t.restricted {
		ownHeaders(h)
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
// refused with 421, with one exception (sameWildcardPortal). It returns the
// name the request is for whenever it passed the name rules (the
// handshake's, or the host's under the exception), and where it leads.
func (p *portal) route(r *http.Request) (names.Name, dest, bool) {
	if r.TLS == nil {
		return names.Name{}, dest{}, false
	}
	return routeRule(p.currentView(), r.TLS.ServerName, r.Host)
}

// routeRule is route's rule, a pure function of v, what blue serves, the
// handshake's server name and the request's host, both as the client sent
// them.
func routeRule(v view, serverName, reqHost string) (names.Name, dest, bool) {
	hs, err := names.FromHandshake(serverName)
	if err != nil {
		return names.Name{}, dest{}, false
	}
	host, err := names.FromHost(reqHost)
	if err != nil {
		return hs, dest{}, false
	}
	d, ok := v.lookup(hs)
	if !ok {
		return hs, dest{}, false
	}
	if host == hs {
		return hs, d, true
	}
	if !sameWildcardPortal(v, d, host) {
		return hs, dest{}, false
	}
	return host, d, true
}

// sameWildcardPortal is the rule of connection reuse under a wildcard
// portal ("Proposed for phase P", P-C10): on a connection whose handshake's
// name reached d, a request for another name, host (already lower case,
// without a port or with ":443": names.FromHost), is accepted only when d
// is a wildcard portal and host is exactly one label under that same
// entry's name: v's one lookup (grant.Grant.Lookup) gives the very entry d
// came from for host. It reaches the socket, entry and access (open) a new
// connection for host would reach. Every other case is false, and the
// request is 421: d a static or fixed name; host the label itself, a deeper
// name, a name under another wildcard portal, or any exact name.
func sameWildcardPortal(v view, d dest, host names.Name) bool {
	if d.e == nil || d.e.Kind != grant.KindWildcard || v.g == nil {
		return false
	}
	e, ok := lookupServed(v.g, host)
	if !ok || e != d.e {
		return false
	}
	p, ok := grant.Parent(host)
	return ok && p.String() == d.e.Name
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
	// after it is answered, at the forwarder's time (portal.socketRefused:
	// the gated log line).
	socketRefused func(name names.Name, word string, now time.Time)
	// entryOf, if set, says which served entry a name's log lines count
	// against, and how the name is shown: under a wildcard portal the
	// portal itself (portal.logEntry), so that names a visitor invents
	// count as one. Unset, each name is its own.
	entryOf func(name names.Name) (names.Name, string)
	// answers gates the lines of blue's own answers (logAnswer), per
	// entry and rule. Its zero value is ready.
	answers logGate[answerKey]
	// portRecord, if set, is told of the word of each connection to a port
	// (portal.recordPort).
	portRecord func(port int, word string)
	// ports connects to a service on 127.0.0.1 (dialLoopback). Nil, its
	// zero value and what a machine that takes sockets only has, means no
	// dialer for ports: a connection to a port fails with the word failed
	// and no system call ("Proposed for phase P", D-4).
	ports func(ctx context.Context, port int) (net.Conn, error)
}

// target is where a request that passed the rules goes.
type target struct {
	// port or socket: where the request goes, exactly one set.
	port      int
	socket    string
	name      names.Name
	websocket bool
	// restricted says the portal is restricted: blue's own answers carry
	// its headers (ownHeaders), whatever the request's credential.
	restricted bool
	// session is the live session a request on a restricted portal was
	// forwarded by, or nil.
	session *link.Session
	// key is the valid key a request on a restricted portal was forwarded
	// by, or nil. At most one of session and key is set.
	key *keyRequest
	// route is what of a request on a route is forwarded, or nil on a
	// portal without one.
	route *routedRequest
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
				return answerAfterClose(c, ex), nil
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
				return answerAfterClose(c, exchangeFrom(ctx)), nil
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
	ex := exchangeFrom(pr.In.Context())
	// A request on a route loses as well the headers that would ask the
	// service for another method or path than the route's; without a route
	// they pass.
	removed := removedRequestHeader
	if ex != nil && ex.route != nil {
		removed = removedRoutedRequestHeader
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
	if ex == nil {
		return
	}
	// A request on a route (SPEC §6, "Proposed for phase O", O-10): the
	// path sent is the route's, exactly as it was compared, and nothing
	// taken from the request-target's decoded form; the raw query as it
	// came. Opaque carries the path's bytes to the request line unescaped.
	if ex.route != nil {
		pr.Out.URL.Path = ex.route.path
		pr.Out.URL.RawPath = ""
		pr.Out.URL.Opaque = ex.route.path
		pr.Out.URL.RawQuery = ex.route.rawQuery
	}
	// A request forwarded by a key (SPEC §6, "Proposed for phase O", O-6):
	// the key's identifier, set by blue alone after every x-portalgun-
	// header the client sent was removed above; no payload, no link
	// header. Authorization passes untouched for a key the application made,
	// so that it checks the same token itself, and is removed for a key
	// portalgun generated. Blue's session cookie is removed, every other
	// cookie passing as it came; a session the request also carried is not
	// told of and not touched.
	if ex.key != nil {
		if ex.key.key.Minted {
			delete(pr.Out.Header, "Authorization")
		}
		pr.Out.Header.Set(headerKey, ex.key.key.ID)
		withoutSessionCookie(pr.Out.Header)
	}
	// A request forwarded by a session: the three headers of SPEC §6, set
	// by blue alone after every x-portalgun- header the client sent was
	// removed above. The payload's header is always sent, empty if there is
	// none. Authorization passes as it came, whatever it holds.
	if ex.session != nil {
		pr.Out.Header.Set(headerLink, string(ex.session.Link))
		pr.Out.Header.Set(headerPayload, ex.session.Payload)
		pr.Out.Header.Set(headerSession, string(ex.session.ID))
		withoutSessionCookie(pr.Out.Header)
	}
}

// withoutSessionCookie removes blue's session cookie from h's Cookie
// lines: it is blue's alone, and the service never sees it. Every other
// cookie passes as it came (SPEC §6).
func withoutSessionCookie(h http.Header) {
	if c := link.WithoutSession(h["Cookie"]); c != nil {
		h["Cookie"] = c
	} else {
		delete(h, "Cookie")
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
	// Every answer, a 101 included, open portals' too, is cleaned of what
	// only blue may send: a service behind an open portal could otherwise
	// set blue's cookie for a sibling restricted portal. A session's answer
	// is also a link name's (linkAnswer).
	if ex.session != nil {
		f.linkAnswer(res.Header, ex.name)
	} else {
		f.removeBlues(res.Header, ex.name)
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
// request carried by a session: only the name's own pages may frame it (SPEC
// §6, "Before phase B is built", item 7).
const framePolicy = "frame-ancestors 'self'"

// linkAnswer is what blue does to a service's answer to a request carried by
// a session, a
// WebSocket's 101 included (SPEC §6): what removeBlues removes, and one
// line of framePolicy added beside whatever content policy the service
// sent, never in its place: a browser applies every policy it is given, so
// the line can only narrow.
func (f *forwarder) linkAnswer(h http.Header, name names.Name) {
	f.removeBlues(h, name)
	h.Add("Content-Security-Policy", framePolicy)
}

// removeBlues removes from a service's header lines on any portal, those of
// an answer, of an informational answer or of trailers, what only blue may
// send (SPEC §6). Every Set-Cookie line that would set a cookie of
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
			f.socketRefused(ex.name, ref.word, f.now())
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

// answerKey is what the lines of blue's own answers are gated by: the
// served entry and the rule.
type answerKey struct {
	entry names.Name
	rule  string
}

// logAnswer logs one of blue's own answers, at most once every busyLogEvery
// for each served entry and rule (a wildcard portal is one entry, whatever
// names visitors invent under it; requests with no name are one more), with
// how many were not logged before it (stage (ii) review, finding 7).
func (f *forwarder) logAnswer(name names.Name, code int, rule string) {
	key, shown := name, name.String()
	if f.entryOf != nil && !name.IsZero() {
		key, shown = f.entryOf(name)
	}
	due, unlogged := f.answers.due(answerKey{key, rule}, f.now())
	if !due {
		return
	}
	if name.IsZero() {
		f.log.Info("request answered by blue", "status", code, "rule", rule, "not_logged", unlogged)
		return
	}
	f.log.Info("request answered by blue", "name", shown, "status", code, "rule", rule, "not_logged", unlogged)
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
// grant.WordFailed. Without a dialer for ports (f.ports nil: a machine that
// takes sockets only, D-4) it is nil and grant.WordFailed, with no system
// call.
func (f *forwarder) dialPort(ctx context.Context, port int) (net.Conn, string) {
	if f.ports == nil {
		return nil, grant.WordFailed
	}
	wait := f.connectWait
	if wait <= 0 {
		wait = defaultConnectWait
	}
	dctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	c, err := f.ports(dctx, port)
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

// answerAfterClose wraps the connection of a forwarded request that is not
// a WebSocket in a closedWriter; a WebSocket's connection is returned as it
// is.
func answerAfterClose(c net.Conn, ex *exchange) net.Conn {
	if ex != nil && ex.websocket {
		return c
	}
	return &closedWriter{Conn: c}
}

// closedWriter is a connection to a service on which a write that finds the
// service gone (it closed the connection, or its reading end) is taken as
// done, and every later write too, with nothing sent. A service may answer
// a request before it reads the body, and close: then the transport's next
// write of the body fails, and it would give up the exchange with a write
// error, and the service's answer, already sent, would be replaced by a
// 502, whenever that error reached it before the answer did. With the
// write taken as done the transport reads the answer, if one was sent, and
// fails as before if none was. Each connection is used for one request
// (DisableKeepAlives), so nothing written after is meant for anyone.
type closedWriter struct {
	net.Conn
	gone atomic.Bool
}

func (c *closedWriter) Write(p []byte) (int, error) {
	if c.gone.Load() {
		return len(p), nil
	}
	n, err := c.Conn.Write(p)
	if err != nil && (errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET)) {
		c.gone.Store(true)
		return len(p), nil
	}
	return n, err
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
