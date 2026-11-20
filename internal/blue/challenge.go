package blue

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

// ErrChallengeListener is Run's refusal to start when the descriptor given
// to the certificate library for its TLS-ALPN challenge server is not a
// listening stream socket ("Proposed for phase P", D-5, the guard).
var ErrChallengeListener = errors.New("blue: the challenge listener is not a listening socket; nothing was started")

// errChallengeSocket: the challenge listener could not be made.
var errChallengeSocket = errors.New("blue: the challenge listener could not be made in the state directory")

// challengeListener is the descriptor the certificate library's TLS-ALPN
// solver is given in place of a port ("Proposed for phase P", D-5): an
// AF_UNIX stream socket, bound to a fresh path in the state directory, put
// into the listening state, and then unlinked, so that nobody can connect to
// it. (It is never listened on unbound: Linux would give it an abstract
// name that anyone on the host can reach.) The library, given
// ListenHost "fd/<n>", duplicates n and accepts on the copy, which nothing
// ever reaches; the authority's challenge arrives through the tunnel and is
// answered by Config.GetCertificate, in blue's own handshake. Blue binds no
// AF_INET or AF_INET6 socket, ever.
//
// It is held for the life of the certificate source and closed only after
// the library has stopped: the library dereferences a nil listener if n is
// not a listening socket when it presents a challenge (certmagic v0.25.6,
// robustTryListen), which listenHost guards.
type challengeListener struct {
	mu sync.Mutex
	fd int // -1 once closed
}

// openChallengeListener makes the challenge listener in dir.
func openChallengeListener(dir string) (*challengeListener, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, errChallengeSocket
	}
	path := filepath.Join(dir, "challenge-"+hex.EncodeToString(b[:])+".sock")
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, errChallengeSocket
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		_ = unix.Close(fd)
		return nil, errChallengeSocket
	}
	// Unlinked at once, listening or not: from here on nobody can connect.
	lerr := unix.Listen(fd, 1)
	uerr := unix.Unlink(path)
	if lerr != nil || uerr != nil {
		_ = unix.Close(fd)
		return nil, errChallengeSocket
	}
	return &challengeListener{fd: fd}, nil
}

// listenHost is the issuer's ListenHost for the listener: "fd/<n>", once
// its descriptor is shown to be a listening stream socket (isListening);
// otherwise ErrChallengeListener, and the library is never given it.
func (c *challengeListener) listenHost() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd < 0 || !isListening(c.fd) {
		return "", ErrChallengeListener
	}
	return "fd/" + strconv.Itoa(c.fd), nil
}

// isListening reports whether fd is a stream socket in the listening state.
func isListening(fd int) bool {
	typ, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || typ != unix.SOCK_STREAM {
		return false
	}
	acc, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	return err == nil && acc == 1
}

// close closes the descriptor. It is safe to call more than once.
func (c *challengeListener) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fd >= 0 {
		_ = unix.Close(c.fd)
		c.fd = -1
	}
}
