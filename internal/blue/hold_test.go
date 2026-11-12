package blue

import (
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
)

// Proves SPEC §9 "Accounts and confinement": the loopback port blue keeps
// taken refuses connections and cannot be bound by another socket, and is
// free again once released.
func TestHeldPort(t *testing.T) {
	h, err := holdPort()
	if err != nil {
		t.Fatal(err)
	}
	defer h.release()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(h.port))

	if c, err := net.DialTimeout("tcp", addr, within); err == nil {
		c.Close()
		t.Fatal("the held port accepted a connection")
	} else if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("dial: %v; want connection refused", err)
	}
	// Go's listeners set SO_REUSEADDR; the bind must fail all the same.
	if ln, err := net.Listen("tcp", addr); err == nil {
		ln.Close()
		t.Fatal("the held port could be bound by another socket")
	} else if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("listen: %v; want address in use", err)
	}
	if ln, err := net.Listen("tcp", ":"+strconv.Itoa(h.port)); err == nil {
		ln.Close()
		t.Fatal("the held port could be bound on every address")
	}

	h.release()
	h.release()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("the port was not released: %v", err)
	}
	ln.Close()
}
