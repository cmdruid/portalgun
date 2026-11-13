// Command portal-hello is a tiny test service for the trials of portalgun.
// It listens on 127.0.0.1 only: there is no flag for the address.
//
//	/        a page that says hello and shows /echo and a WebSocket round trip
//	/echo    the request's method, host, X-Forwarded-For, X-Forwarded-Proto and every header, as JSON
//	/ws      a WebSocket that echoes each message
//	/stream  five lines, 300 ms apart, flushed after each
//	/count   how many requests each path has received, as JSON
//	/attack  a page that tries a victim name's service from this name (?victim=<host>)
//	/own     a page that tries this name's own WebSocket and fetch
//
// The handler is in internal/hello.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/cmdruid/portalgun/internal/hello"
)

const maxHeader = 64 << 10

func server() *http.Server {
	return &http.Server{
		Handler:           hello.Handler(),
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
