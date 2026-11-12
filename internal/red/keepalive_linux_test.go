package red

import (
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// recordingListener hands each connection it accepts to conns as well.
type recordingListener struct {
	net.Listener
	conns chan net.Conn
}

func (l *recordingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.conns <- c
	}
	return c, err
}

// Proves SPEC §11: red's connections to browsers use TCP keep-alive, probes
// after a minute of silence, every fifteen seconds, the connection ended
// after four go unanswered.
func TestKeepAlive(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	f.load(f.goodStatement(1), f.grantFor(p, 1, "app."+zone))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rl := &recordingListener{Listener: ln, conns: make(chan net.Conn, 4)}
	f.serveOn(rl)
	f.mustBlue(p, nil)
	<-rl.conns // the tunnel's
	f.echoConn("app." + zone)

	var c net.Conn
	select {
	case c = <-rl.conns:
	case <-time.After(within):
		t.Fatal("no browser connection accepted")
	}
	tc, ok := c.(*net.TCPConn)
	if !ok {
		t.Fatal("not a TCP connection")
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	opts := []struct {
		what        string
		level, name int
		want        int
	}{
		// Proves SPEC §11: red's connections to browsers use TCP keep-alive.
		{"keep-alive", unix.SOL_SOCKET, unix.SO_KEEPALIVE, 1},
		// Proves SPEC §11: keep-alive probes start after a minute of silence.
		{"idle", unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 60},
		// Proves SPEC §11: keep-alive probes are sent every fifteen seconds.
		{"interval", unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, 15},
		// Proves SPEC §11: the connection is ended after four probes go unanswered.
		{"probes", unix.IPPROTO_TCP, unix.TCP_KEEPCNT, 4},
	}
	for _, o := range opts {
		var got int
		var gerr error
		if err := raw.Control(func(fd uintptr) { got, gerr = unix.GetsockoptInt(int(fd), o.level, o.name) }); err != nil {
			t.Fatal(err)
		}
		if gerr != nil || got != o.want {
			t.Errorf("%s: %d (%v), want %d", o.what, got, gerr, o.want)
		}
	}
}
