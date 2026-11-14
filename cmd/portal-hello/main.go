// Command portal-hello is a tiny test service for the trials of portalgun.
// It listens on 127.0.0.1 only (--port) or on a Unix socket (--socket): there
// is no flag for the address, and exactly one of the two flags is given.
//
//	/        a page that says hello and shows /echo and a WebSocket round trip
//	/echo    the request's method, host, path, raw request-target, raw query, X-Forwarded-For, X-Forwarded-Proto and every header, as JSON
//	/ws      a WebSocket that echoes each message
//	/stream  five lines, 300 ms apart, flushed after each
//	/count   how many requests each path has received, as JSON
//	/attack  a page that tries a victim name's service from this name (?victim=<host>)
//	/own     a page that tries this name's own WebSocket and fetch
//
// The handler is in internal/hello.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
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

const usage = "usage: portal-hello (--port <port> | --socket <path>)"

func main() {
	fs := flag.NewFlagSet("portal-hello", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	port := fs.Int("port", 0, "port on 127.0.0.1")
	socket := fs.String("socket", "", "path of a Unix socket")
	if err := fs.Parse(os.Args[1:]); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if (*port != 0) == (*socket != "") || *port < 0 || *port > 65535 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var ln net.Listener
	var err error
	if *socket != "" {
		ln, err = hello.ListenSocket(*socket)
	} else {
		ln, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "portal-hello: cannot listen")
		os.Exit(1)
	}
	srv := server()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-stop
		// Shutdown closes the listener, which removes a socket's file.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if srv.Shutdown(ctx) != nil {
			srv.Close()
		}
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "portal-hello: stopped")
		os.Exit(1)
	}
	<-done
}
