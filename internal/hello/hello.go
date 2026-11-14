// Package hello is the handler of portal-hello, the test service of
// portalgun's trials. It is a package so that tests can run the very same
// service in-process.
//
//	/                  a page that says hello and shows /echo and a WebSocket round trip
//	/echo              the request as the service saw it, as JSON, every header included
//	/ws                a WebSocket that echoes each message
//	/stream            five lines, 300 ms apart, flushed after each
//	/count             how many requests each path has received so far, as JSON
//	/attack?victim=H   a page that tries, from its own name, a WebSocket, two fetches
//	                   with credentials and a frame against https://H
//	/own               a page that tries a WebSocket and a fetch against its own name
package hello

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/websocket"
)

const (
	maxMessage  = 64 << 10
	wsIdle      = 60 * time.Second
	streamLines = 5
	streamGap   = 300 * time.Millisecond
	// maxPaths bounds what /count keeps: paths come from the network.
	maxPaths = 256
	// maxPathBytes bounds the length of a path /count keeps.
	maxPathBytes = 200
	// otherPath is where /count puts requests once maxPaths are kept.
	otherPath = "(other)"
)

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>portal-hello</title></head>
<body>
<h1>hello</h1>
<p>echo: <code id="echo">waiting</code></p>
<p>websocket: <code id="ws">waiting</code></p>
<script>
fetch("/echo").then(function (r) { return r.text(); })
  .then(function (t) { document.getElementById("echo").textContent = t; })
  .catch(function (e) { document.getElementById("echo").textContent = "failed: " + e; });
var proto = location.protocol === "https:" ? "wss:" : "ws:";
var sock = new WebSocket(proto + "//" + location.host + "/ws");
sock.onopen = function () { sock.send("ping"); };
sock.onmessage = function (m) { document.getElementById("ws").textContent = "got " + m.data; sock.close(); };
sock.onerror = function () { document.getElementById("ws").textContent = "failed"; };
</script>
</body></html>
`

// attackPage is the page of /attack. VICTIM is replaced by a JSON string
// that has passed ValidHost. The report is the text of the element "result".
const attackPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>attack</title></head>
<body>
<pre id="result">pending</pre>
<script>
"use strict";
const victim = VICTIM;
const report = {ws: "pending", fetchNoCors: "pending", fetchCors: "pending", frame: "pending", done: false};
const out = document.getElementById("result");
function publish() { out.textContent = JSON.stringify(report); }
function tryWS() {
  return new Promise(function (resolve) {
    let opened = false;
    const finish = function (what) { report.ws = what; resolve(); };
    const timer = setTimeout(function () { finish("timeout"); }, 10000);
    let sock;
    try { sock = new WebSocket("wss://" + victim + "/ws"); } catch (e) { clearTimeout(timer); finish("error"); return; }
    sock.onopen = function () { opened = true; clearTimeout(timer); finish("opened"); sock.close(); };
    sock.onerror = function () { if (!opened) { clearTimeout(timer); finish("failed"); } };
  });
}
function tryFetch(mode, key) {
  return fetch("https://" + victim + "/echo", {credentials: "include", mode: mode})
    .then(function (r) { report[key] = "answered:" + r.type + ":" + r.status; })
    .catch(function () { report[key] = "failed"; });
}
function tryFrame() {
  return new Promise(function (resolve) {
    const f = document.createElement("iframe");
    const finish = function (what) { report.frame = what; resolve(); };
    const timer = setTimeout(function () { finish("timeout"); }, 10000);
    f.onload = function () {
      clearTimeout(timer);
      let readable = false;
      try { readable = !!f.contentDocument; } catch (e) {}
      finish(readable ? "loaded:readable" : "loaded:opaque");
    };
    f.src = "https://" + victim + "/";
    document.body.appendChild(f);
  });
}
tryWS().then(function () { publish(); return tryFetch("no-cors", "fetchNoCors"); })
  .then(function () { publish(); return tryFetch("cors", "fetchCors"); })
  .then(function () { publish(); return tryFrame(); })
  .then(function () { report.done = true; publish(); });
</script>
</body></html>
`

// ownPage is the page of /own: what must keep working on a name's own origin.
const ownPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>own</title></head>
<body>
<pre id="result">pending</pre>
<script>
"use strict";
const report = {ws: "pending", fetch: "pending", done: false};
const out = document.getElementById("result");
function publish() { out.textContent = JSON.stringify(report); }
function tryWS() {
  return new Promise(function (resolve) {
    const finish = function (what) { report.ws = what; resolve(); };
    const timer = setTimeout(function () { finish("timeout"); }, 10000);
    const sock = new WebSocket((location.protocol === "https:" ? "wss:" : "ws:") + "//" + location.host + "/ws");
    sock.onopen = function () { sock.send("ping"); };
    sock.onmessage = function (m) { clearTimeout(timer); finish("echo:" + m.data); sock.close(); };
    sock.onerror = function () { clearTimeout(timer); finish("failed"); };
  });
}
function tryFetch() {
  return fetch("/echo").then(function (r) { report.fetch = "status:" + r.status; })
    .catch(function () { report.fetch = "failed"; });
}
tryWS().then(function () { publish(); return tryFetch(); })
  .then(function () { report.done = true; publish(); });
</script>
</body></html>
`

// ValidHost says whether s is a host name /attack accepts: letters, digits,
// hyphens and dots only, from one to 253 bytes.
func ValidHost(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			return false
		}
	}
	return true
}

// echoReply is what /echo says of a request. The first four fields are the
// ones the smoke scripts read; Headers is every header the service received.
type echoReply struct {
	Method  string              `json:"method"`
	Host    string              `json:"host"`
	For     string              `json:"X-Forwarded-For"`
	Proto   string              `json:"X-Forwarded-Proto"`
	Headers map[string][]string `json:"headers"`
	// Path is the request's decoded path, Target its raw request-target as
	// the service received it, and Query its raw query, without the "?".
	Path   string `json:"path"`
	Target string `json:"target"`
	Query  string `json:"query"`
}

// service is the state of one handler: what it has been asked for.
type service struct {
	mu     sync.Mutex
	counts map[string]int
}

// count records a request for path.
func (s *service) count(path string) {
	if len(path) > maxPathBytes {
		path = path[:maxPathBytes]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, known := s.counts[path]; !known && len(s.counts) >= maxPaths {
		path = otherPath
	}
	s.counts[path]++
}

func (s *service) snapshot() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]int, len(s.counts))
	for k, v := range s.counts {
		out[k] = v
	}
	return out
}

func html(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, body)
}

func jsonReply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

// ListenSocket listens on the Unix socket at path. A path that exists is
// refused unless it is a socket on which nothing is listening: that stale
// file is removed (and only a socket ever is). The new socket file is mode
// 0660. The returned listener removes the file when it is closed.
func ListenSocket(path string) (net.Listener, error) {
	fi, err := os.Lstat(path)
	switch {
	case err == nil:
		if fi.Mode().Type() != os.ModeSocket {
			return nil, errors.New("hello: the path exists and is not a socket")
		}
		c, derr := net.Dial("unix", path)
		if derr == nil {
			c.Close()
			return nil, errors.New("hello: a service is listening on the socket")
		}
		if !errors.Is(derr, syscall.ECONNREFUSED) {
			return nil, errors.New("hello: the socket could not be tested")
		}
		if err := os.Remove(path); err != nil {
			return nil, errors.New("hello: the stale socket could not be removed")
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, errors.New("hello: the path could not be examined")
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, errors.New("hello: cannot listen on the socket")
	}
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return nil, errors.New("hello: cannot set the socket's mode")
	}
	return ln, nil
}

// Handler returns a new service. Each has its own counts.
func Handler() http.Handler {
	s := &service{counts: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) { html(w, page) })
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		jsonReply(w, echoReply{
			Method:  r.Method,
			Host:    r.Host,
			For:     r.Header.Get("X-Forwarded-For"),
			Proto:   r.Header.Get("X-Forwarded-Proto"),
			Headers: r.Header,
			Path:    r.URL.Path,
			Target:  r.RequestURI,
			Query:   r.URL.RawQuery,
		})
	})
	mux.HandleFunc("/count", func(w http.ResponseWriter, r *http.Request) { jsonReply(w, s.snapshot()) })
	mux.HandleFunc("/attack", func(w http.ResponseWriter, r *http.Request) {
		victim := r.URL.Query().Get("victim")
		if !ValidHost(victim) {
			http.Error(w, "victim must be a host name", http.StatusBadRequest)
			return
		}
		quoted, err := json.Marshal(victim)
		if err != nil {
			http.Error(w, "victim must be a host name", http.StatusBadRequest)
			return
		}
		html(w, strings.Replace(attackPage, "VICTIM", string(quoted), 1))
	})
	mux.HandleFunc("/own", func(w http.ResponseWriter, r *http.Request) { html(w, ownPage) })
	mux.Handle("/ws", websocket.Handler(func(ws *websocket.Conn) {
		defer ws.Close()
		ws.MaxPayloadBytes = maxMessage
		for {
			// The hijack leaves the connection's deadlines to this handler.
			ws.SetDeadline(time.Now().Add(wsIdle))
			var msg string
			if websocket.Message.Receive(ws, &msg) != nil {
				return
			}
			if websocket.Message.Send(ws, msg) != nil {
				return
			}
		}
	}))
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fl, _ := w.(http.Flusher)
		for i := 1; i <= streamLines; i++ {
			if i > 1 {
				select {
				case <-time.After(streamGap):
				case <-r.Context().Done():
					return
				}
			}
			fmt.Fprintf(w, "line %d\n", i)
			if fl != nil {
				fl.Flush()
			}
		}
	})
	// Every request is counted as it arrives, whatever becomes of it.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.count(r.URL.Path)
		mux.ServeHTTP(w, r)
	})
}
