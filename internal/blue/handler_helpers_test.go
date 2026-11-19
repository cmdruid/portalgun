package blue

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testHandler is blue's request handler for f's machine, as a tunnel makes
// it, with clock as its steady clock and reg as its registry of browser
// connections (nil for none). Its timers never fire.
func testHandler(f *fixture, clock func() time.Time, reg *browserConns) *handler {
	p := f.blue.impl
	never := func(time.Duration, func()) func() bool { return func() bool { return true } }
	fwd := newForwarder(slog.New(f.log), p.cfg.limits(), clock, never)
	if p.cfg.AllowPorts {
		fwd.ports = dialLoopback
	}
	return &handler{p: p, fwd: fwd, conns: reg}
}

// handlerRequest is a request on a connection whose handshake named host,
// with the header lines given ("Name: value") and body if not empty, on
// conn if it is not nil.
func handlerRequest(method, host, target, body string, conn *tls.Conn, lines ...string) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "https://"+host+target, rd)
	r.TLS = &tls.ConnectionState{ServerName: host}
	r.RemoteAddr = browserAddr.String()
	for _, l := range lines {
		k, v, _ := strings.Cut(l, ": ")
		r.Header.Add(k, v)
	}
	if conn != nil {
		r = r.WithContext(context.WithValue(r.Context(), connKey{}, conn))
	}
	return r
}

// pipeConn is a browser connection that goes nowhere, as a handler sees it.
func pipeConn(t *testing.T) *tls.Conn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return tls.Server(a, &tls.Config{})
}

// serve runs h on r and returns what it wrote, and whether it ended the
// request with http.ErrAbortHandler (no answer at all).
func serve(h *handler, r *http.Request) (rec *httptest.ResponseRecorder, aborted bool) {
	rec = httptest.NewRecorder()
	defer func() {
		if v := recover(); v != nil {
			if v != http.ErrAbortHandler {
				panic(v)
			}
			aborted = true
		}
	}()
	h.ServeHTTP(rec, r)
	return rec, false
}
