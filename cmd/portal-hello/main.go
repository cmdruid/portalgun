// Command portal-hello is a tiny test service for the trials of portalgun.
// It listens on 127.0.0.1 only: there is no flag for the address.
//
//	/        a page that says hello and shows /echo and a WebSocket round trip
//	/echo    the request's method, host, X-Forwarded-For and X-Forwarded-Proto, as JSON
//	/ws      a WebSocket that echoes each message
//	/stream  five lines, 300 ms apart, flushed after each
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/net/websocket"
)

const (
	maxHeader   = 64 << 10
	maxMessage  = 64 << 10
	wsIdle      = 60 * time.Second
	streamLines = 5
	streamGap   = 300 * time.Millisecond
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

// echoReply is all that /echo says of a request.
type echoReply struct {
	Method string `json:"method"`
	Host   string `json:"host"`
	For    string `json:"X-Forwarded-For"`
	Proto  string `json:"X-Forwarded-Proto"`
}

func handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, page)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(echoReply{
			Method: r.Method,
			Host:   r.Host,
			For:    r.Header.Get("X-Forwarded-For"),
			Proto:  r.Header.Get("X-Forwarded-Proto"),
		})
	})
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
	return mux
}

func server() *http.Server {
	return &http.Server{
		Handler:           handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHeader,
	}
}

func main() {
	fs := flag.NewFlagSet("portal-hello", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	port := fs.Int("port", 8080, "port on 127.0.0.1")
	if err := fs.Parse(os.Args[1:]); err != nil || fs.NArg() != 0 || *port < 1 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "usage: portal-hello [--port <port>]")
		os.Exit(2)
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		fmt.Fprintln(os.Stderr, "portal-hello: cannot listen on that port")
		os.Exit(1)
	}
	if err := server().Serve(ln); err != nil {
		fmt.Fprintln(os.Stderr, "portal-hello: stopped")
		os.Exit(1)
	}
}
