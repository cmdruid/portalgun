package blue

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"sync"

	"github.com/cmdruid/portalgun/internal/names"
)

// Fixed bodies. Nothing a client or a service sent is ever put in a
// response blue makes itself.
const (
	bodyMisdirected = "misdirected request\n"
	bodyBadGateway  = "bad gateway\n"
	bodyClosing     = "service unavailable\n"
)

// handler applies the request rule and forwards what passes.
type handler struct {
	p   *portal
	fwd *forwarder

	mu     sync.Mutex
	closed bool
	active sync.WaitGroup
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		fixed(w, http.StatusServiceUnavailable, bodyClosing)
		return
	}
	h.active.Add(1)
	h.mu.Unlock()
	defer h.active.Done()

	port, ok := h.p.route(r)
	if !ok {
		fixed(w, http.StatusMisdirectedRequest, bodyMisdirected)
		return
	}
	h.fwd.serve(w, r, port)
}

// closeAndWait refuses further requests and waits for those under way.
func (h *handler) closeAndWait() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.active.Wait()
}

// route is the request rule (SPEC §5): the request's host (names.FromHost)
// must equal its connection's handshake name (names.FromHandshake), and the
// grant in force at this moment must still serve that name. It returns the
// entry's port.
func (p *portal) route(r *http.Request) (int, bool) {
	if r.TLS == nil {
		return 0, false
	}
	hs, err := names.FromHandshake(r.TLS.ServerName)
	if err != nil {
		return 0, false
	}
	host, err := names.FromHost(r.Host)
	if err != nil || host != hs {
		return 0, false
	}
	e, ok := lookupServed(p.grant.Load(), hs)
	if !ok {
		return 0, false
	}
	return e.Port, true
}

func fixed(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

// forwarder sends requests to services on 127.0.0.1, by plain HTTP.
type forwarder struct {
	proxy     *httputil.ReverseProxy
	transport *http.Transport
}

// portKey carries the entry's port from the handler to the proxy's Rewrite
// and its transport's dialer, in the request's context.
type portKey struct{}

var errNoPort = errors.New("blue: no service port for this request")

func portFrom(ctx context.Context) (int, bool) {
	port, ok := ctx.Value(portKey{}).(int)
	return port, ok && port >= 1 && port <= 65535
}

func loopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func newForwarder() *forwarder {
	var d net.Dialer
	t := &http.Transport{
		Proxy: nil, // never a proxy from the environment
		// The address handed in is ignored: blue dials the literal
		// loopback address and the entry's port, never a name.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			port, ok := portFrom(ctx)
			if !ok {
				return nil, errNoPort
			}
			return d.DialContext(ctx, "tcp4", loopback(port))
		},
		// Pass bodies through as the service sent them.
		DisableCompression:  true,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     idleLimit,
	}
	f := &forwarder{transport: t}
	f.proxy = &httputil.ReverseProxy{
		Rewrite:       rewrite,
		Transport:     t,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			fixed(w, http.StatusBadGateway, bodyBadGateway)
		},
	}
	return f
}

// rewrite builds the request to the service. Header changes of later steps
// go here: it runs after the hop-by-hop headers have been removed.
func rewrite(pr *httputil.ProxyRequest) {
	port, ok := portFrom(pr.In.Context())
	if !ok {
		// The dialer refuses too; this keeps the URL from naming anything.
		port = 0
	}
	pr.Out.URL.Scheme = "http"
	pr.Out.URL.Host = loopback(port)
	pr.Out.Host = pr.In.Host
}

func (f *forwarder) serve(w http.ResponseWriter, r *http.Request, port int) {
	f.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), portKey{}, port)))
}

func (f *forwarder) close() {
	f.transport.CloseIdleConnections()
}
