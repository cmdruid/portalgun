package blue

import (
	"context"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Proves SPEC §6 ("Proposed for phase N", N-27): blue connects to
// 127.0.0.1 on the entry's port and asks nothing of who listens there: a
// plain listener's connection is returned with nothing sent on it, and a
// port nothing listens on gives no connection.
func TestPortDialedWithNoOtherQuestion(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	f := newForwarder(slog.New(slog.NewTextHandler(io.Discard, nil)), limits{}, time.Now, machineAfter)
	f.ports = dialLoopback

	got := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		got <- b
	}()
	c, word := f.dialPort(context.Background(), port)
	if c == nil || word != grant.WordOK {
		t.Fatalf("no connection to a port that is listened on: %q", word)
	}
	c.Close()
	if b := <-got; len(b) != 0 {
		t.Fatalf("blue wrote %d bytes before the request", len(b))
	}

	if c, word := f.dialPort(context.Background(), deadPort(t)); c != nil || word != grant.WordNothingListening {
		if c != nil {
			c.Close()
		}
		t.Fatalf("a connection to a port nothing listens on: %q", word)
	}
}
