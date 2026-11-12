package blue

import (
	"errors"
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

var errHeldPort = errors.New("blue: no loopback port could be reserved")

// heldPort is a loopback TCP port that is taken and can never be connected
// to: a socket bound to it and never put into the listening state. The
// kernel refuses a connection to it, and refuses anyone else's attempt to
// bind it, for as long as the socket is open.
//
// The socket is made without SO_REUSEADDR. With it, Linux would let another
// socket that also sets it (as Go's listeners do) bind the same port.
type heldPort struct {
	port int

	mu sync.Mutex
	fd int // -1 once released
}

// holdPort reserves a loopback port the kernel picks.
func holdPort() (*heldPort, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return nil, errHeldPort
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		_ = unix.Close(fd)
		return nil, errHeldPort
	}
	sa, err := unix.Getsockname(fd)
	if err != nil {
		_ = unix.Close(fd)
		return nil, errHeldPort
	}
	in4, ok := sa.(*unix.SockaddrInet4)
	if !ok || in4.Port == 0 || !net.IP(in4.Addr[:]).IsLoopback() {
		_ = unix.Close(fd)
		return nil, errHeldPort
	}
	return &heldPort{port: in4.Port, fd: fd}, nil
}

// release gives the port back. It is safe to call more than once.
func (h *heldPort) release() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fd >= 0 {
		_ = unix.Close(h.fd)
		h.fd = -1
	}
}
