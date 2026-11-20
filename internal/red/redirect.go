package red

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/names"
)

// The defaults of RedirectConfig (SPEC §11, "Port 80").
const (
	defaultRedirectHeaderTimeout = 10 * time.Second
	defaultRedirectMaxConns      = 200
	defaultRedirectMaxPerSource  = 10
	// redirectMaxRead is the most bytes read from one connection on port
	// 80: the request line and the headers, which must fit in 8 kB.
	redirectMaxRead = 8 << 10
	// redirectMaxTarget is the most bytes of path and query a redirect
	// carries.
	redirectMaxTarget = 2000
)

// The reasons port 80 refuses a request. Each is a fixed word, safe to log.
const (
	refuseHost   = "host"
	refusePath   = "path"
	refuseLength = "length"
	// refuseAuthorization: the request carries an Authorization header.
	refuseAuthorization = "authorization"
)

// redirectBadRequest is the body of every 400 red's own handler sends.
const redirectBadRequest = "bad request\n"

// redirectAuthorizationRefusal is the body of the 403 a request that
// carries an Authorization header gets.
const redirectAuthorizationRefusal = "a request with credentials is served only over https\n"

// RedirectConfig is what ServeRedirect is started with.
type RedirectConfig struct {
	// Zone is red's zone. Only a name one or more labels below it is
	// redirected.
	Zone names.Name
	// HeaderTimeout is how long a connection has to send its request's
	// headers. Default 10 s.
	HeaderTimeout time.Duration
	// MaxConns and MaxPerSource bound the connections open at once, in all
	// and from one source (one IPv4 address or IPv6 /64). Default 200 and
	// 10. A connection over either is closed with nothing read or sent.
	MaxConns, MaxPerSource int
	// Log receives one fixed line for each refusal. Nil discards it.
	Log *slog.Logger
	// Relay is the red whose pushed file in force says which machines may
	// relay, and to which hosts ("Proposed for phase P", D-12; relay.go).
	// Nil relays nothing: every CONNECT request is refused.
	Relay *Red
}

// ServeRedirect answers HTTP on ln until ctx ends or ln fails (SPEC §11,
// "Port 80"). When ctx ends it closes ln and every connection, and returns
// nil; if ln fails it returns that error.
//
// A CONNECT request is a machine's request for a relay to its certificate
// authority, and is answered as relay.go says, before any rule below; with
// no Relay it is refused. Every other request is answered as follows.
//
// A request that carries an Authorization header gets 403 with a short
// fixed body, whatever its host, and is never redirected (SPEC §6,
// "Proposed for phase O", O-7). Any other request whose host is a valid name
// under cfg.Zone, with no port or port 80, gets 308 Permanent Redirect to the same name and path over HTTPS, with
// an empty body, whether or not the name is granted: the answer tells nobody
// which names exist. Every other request gets 400 with a short fixed body,
// or, if it is not a request Go's parser accepts within the limits, an
// answer of the parser's own (a fixed 400) or the connection closed. A
// request's line and headers must arrive within HeaderTimeout and be at most
// 8 kB in all; its body is never read; every answer closes its connection.
func ServeRedirect(ctx context.Context, ln net.Listener, cfg RedirectConfig) error {
	if cfg.Zone.IsZero() {
		_ = ln.Close()
		return errors.New("red: the redirect has no zone")
	}
	if cfg.HeaderTimeout < 0 || cfg.MaxConns < 0 || cfg.MaxPerSource < 0 {
		_ = ln.Close()
		return errors.New("red: the redirect's config has a negative value")
	}
	if cfg.HeaderTimeout == 0 {
		cfg.HeaderTimeout = defaultRedirectHeaderTimeout
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = defaultRedirectMaxConns
	}
	if cfg.MaxPerSource == 0 {
		cfg.MaxPerSource = defaultRedirectMaxPerSource
	}
	lg := cfg.Log
	if lg == nil {
		lg = slog.New(slog.DiscardHandler)
	}
	rl := &redirectListener{
		Listener: ln,
		lim:      newLimiter(limits{total: cfg.MaxConns, perSource: cfg.MaxPerSource}),
		log:      lg,
	}
	// The relays run in their handlers, which outlive srv.Close: they are
	// cut when ctx ends or ServeRedirect returns, and waited for.
	ctx, cancel := context.WithCancel(ctx)
	h := &redirectHandler{zone: cfg.Zone, log: lg, relay: cfg.Relay, ctx: ctx}
	defer h.shut(cancel)
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: cfg.HeaderTimeout,
		ReadTimeout:       cfg.HeaderTimeout,
		WriteTimeout:      cfg.HeaderTimeout,
		IdleTimeout:       cfg.HeaderTimeout,
		// The connection itself ends after redirectMaxRead bytes; this is
		// set above it so that the parser's own limit is never the one hit.
		MaxHeaderBytes: 2 * redirectMaxRead,
		// The parser's own messages are not wanted, and the standard
		// logger is shared.
		ErrorLog:    log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	srv.SetKeepAlivesEnabled(false)

	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	err := srv.Serve(rl)
	_ = srv.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// redirectHandler answers every request on port 80.
type redirectHandler struct {
	zone  names.Name
	log   *slog.Logger
	relay *Red
	// ctx ends when ServeRedirect does.
	ctx context.Context
	// mu guards closed, wg's counting up, and offLog, which gates the line
	// logged for a CONNECT refused because there is no relay. wg counts the
	// CONNECT handlers running; once closed, none starts.
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
	offLog logGate
	offClk clock.Clock
}

// shut ends the relays (cancel ends ctx) and waits for their handlers.
func (h *redirectHandler) shut(cancel context.CancelFunc) {
	cancel()
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
	h.wg.Wait()
}

func (h *redirectHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			// An answer is written: a handler that writes none would send 200.
			refuseRelay(w, relayRefuseOff)
			return
		}
		h.wg.Add(1)
		h.mu.Unlock()
		defer h.wg.Done()
		h.connect(w, r)
		return
	}
	hd := w.Header()
	hd["Date"] = nil // so that two answers differ only in what they say
	hd.Set("Connection", "close")
	if _, ok := r.Header["Authorization"]; ok {
		// 403 (SPEC §6, "Proposed for phase O", O-7): the request is
		// understood and refused. Its credential has crossed the network in
		// the clear; a client sent here by mistake must fail loudly, not be
		// carried on to https as if nothing happened. The body and the log
		// say nothing of the header, the host, the path or the query.
		h.log.Info("port 80: request refused", "reason", refuseAuthorization)
		hd.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, redirectAuthorizationRefusal)
		return
	}
	loc, reason := redirectLocation(h.zone, r.Host, r.URL.EscapedPath(), r.URL.RawQuery)
	if reason != "" {
		h.log.Info("port 80: request refused", "reason", reason)
		hd.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, redirectBadRequest)
		return
	}
	hd.Set("Location", loc)
	w.WriteHeader(http.StatusPermanentRedirect)
}

// redirectLocation returns where a request on port 80 for host, path and
// query is sent: "https://" + the name + path, and "?" + query if there is
// one. path and query are what Go's parser gives as the request's escaped
// path and raw query. It returns the reason instead if host is not a valid
// name under zone (with no port or port 80), if path does not begin with
// "/", if either holds a byte outside 0x21 to 0x7E, or if they are longer
// than 2000 bytes in all.
func redirectLocation(zone names.Name, host, path, query string) (string, string) {
	h := strings.TrimSuffix(host, ":80")
	if h == "" || strings.Contains(h, ":") {
		return "", refuseHost
	}
	n, err := names.FromHandshake(h)
	if err != nil {
		return "", refuseHost
	}
	if _, ok := n.Below(zone); !ok {
		return "", refuseHost
	}
	if len(path)+len(query) > redirectMaxTarget {
		return "", refuseLength
	}
	if !strings.HasPrefix(path, "/") || !printable(path) || !printable(query) {
		return "", refusePath
	}
	loc := "https://" + n.String() + path
	if query != "" {
		loc += "?" + query
	}
	return loc, ""
}

// printable reports whether every byte of s is between 0x21 and 0x7E.
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// redirectListener counts the connections open on port 80, closes at once
// any over the limits, and bounds what is read from each.
type redirectListener struct {
	net.Listener
	lim *limiter
	log *slog.Logger
}

func (l *redirectListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		client, ok := clientAddr(c)
		if !ok {
			_ = c.Close()
			l.log.Info("port 80: connection refused", "reason", "address")
			continue
		}
		src, _ := sourceOf(client.Addr())
		pl, reason := l.lim.accept(src)
		if pl == nil {
			_ = c.Close()
			l.log.Info("port 80: connection refused", "reason", reason, "client", client.Addr().String())
			continue
		}
		return &redirectConn{Conn: c, pl: pl, left: redirectMaxRead}, nil
	}
}

// redirectConn is one connection on port 80. Reading ends after its limit;
// closing it gives back its place.
type redirectConn struct {
	net.Conn
	pl *place

	mu   sync.Mutex
	left int
	once sync.Once
}

func (c *redirectConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	left := c.left
	c.mu.Unlock()
	if left <= 0 {
		return 0, io.EOF
	}
	if len(p) > left {
		p = p[:left]
	}
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.left -= n
	c.mu.Unlock()
	return n, err
}

// lift ends the limit on reading: the connection has become a relay, which
// counts its own bytes.
func (c *redirectConn) lift() {
	c.mu.Lock()
	c.left = math.MaxInt
	c.mu.Unlock()
}

// refusedOff logs a CONNECT refused because there is no relay, at most once
// every relayLogEvery.
func (h *redirectHandler) refusedOff() {
	h.mu.Lock()
	if h.offClk == nil {
		h.offClk = clock.System()
	}
	due, unlogged := h.offLog.dueEvery(h.offClk.Elapsed(), relayLogEvery)
	h.mu.Unlock()
	if due {
		h.log.Info("port 80: relay refused", "reason", relayRefuseOff, "not_logged", unlogged)
	}
}

func (c *redirectConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.pl.release)
	return err
}
