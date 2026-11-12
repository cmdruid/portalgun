package red

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"slices"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// maxHello is the most bytes red reads from a connection while waiting for
// its TLS hello. A hello still incomplete after this many is refused.
const maxHello = 64 << 10

// hello is what red takes from a client's TLS hello: the server name, already
// checked, whether the tunnel's protocol was offered, and whether the hello
// is a challenge handshake's, offering the challenge protocol and no other.
// The server name as the client sent it is never kept.
type hello struct {
	name      names.Name
	tunnel    bool
	challenge bool
}

// readHello reads a TLS hello from r without answering it, using the standard
// library's parser, and returns what red routes by together with every byte
// it read, which the caller must give again before the rest of the
// connection. It reads at most limit bytes.
//
// It fails if r ends or fails first, if the bytes are not a TLS hello, if the
// hello is larger than limit, if it names no server, or if the server name is
// not a valid name. Its errors are fixed texts that hold nothing read from r.
func readHello(r io.Reader, limit int) (hello, []byte, error) {
	view := &helloView{r: r, limit: limit}
	var (
		got      bool
		captured hello
		nameErr  error
	)
	stop := errors.New("red: hello read")
	cfg := &tls.Config{
		GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			got = true
			if info.ServerName == "" {
				nameErr = errNoServerName
				return nil, stop
			}
			n, err := names.FromHandshake(info.ServerName)
			if err != nil {
				nameErr = errBadServerName
				return nil, stop
			}
			captured = hello{
				name:      n,
				tunnel:    slices.Contains(info.SupportedProtos, tunnel.Protocol),
				challenge: len(info.SupportedProtos) == 1 && info.SupportedProtos[0] == challengeProto,
			}
			return nil, stop
		},
	}
	// The handshake always fails: either the hello is refused, or the
	// callback stops it. Its error comes from parsing client bytes and is
	// never passed on.
	_ = tls.Server(view, cfg).Handshake()
	switch {
	case view.over:
		return hello{}, nil, errHelloTooLarge
	case !got:
		return hello{}, nil, errNotHello
	case nameErr != nil:
		return hello{}, nil, nameErr
	}
	return captured, view.rec, nil
}

// The reasons a hello is refused. Their texts are fixed, and safe to log.
var (
	errHelloTooLarge = errors.New("red: hello larger than the limit")
	errNotHello      = errors.New("red: no TLS hello")
	errNoServerName  = errors.New("red: hello names no server")
	errBadServerName = errors.New("red: server name is not a valid name")
)

// helloView is a read-only view of a client connection for the TLS parser. It
// records every byte read, reads no more than limit in all, and refuses every
// write, so the parser can never send the client anything, not even an
// alert.
type helloView struct {
	r     io.Reader
	rec   []byte
	limit int
	over  bool
}

func (v *helloView) Read(p []byte) (int, error) {
	left := v.limit - len(v.rec)
	if left <= 0 {
		v.over = true
		return 0, errHelloTooLarge
	}
	if len(p) > left {
		p = p[:left]
	}
	n, err := v.r.Read(p)
	v.rec = append(v.rec, p[:n]...)
	return n, err
}

var errReadOnly = errors.New("red: the hello is not answered")

func (v *helloView) Write([]byte) (int, error)        { return 0, errReadOnly }
func (v *helloView) Close() error                     { return nil }
func (v *helloView) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (v *helloView) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (v *helloView) SetDeadline(time.Time) error      { return nil }
func (v *helloView) SetReadDeadline(time.Time) error  { return nil }
func (v *helloView) SetWriteDeadline(time.Time) error { return nil }

// replayConn gives back the bytes read for the hello before the rest of the
// connection. It is read by one goroutine at a time.
type replayConn struct {
	net.Conn
	pending []byte
}

func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		if len(c.pending) == 0 {
			c.pending = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}
