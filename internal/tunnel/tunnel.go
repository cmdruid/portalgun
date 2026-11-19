// Package tunnel is the connection between a blue and its red
// (SPEC §10, "Tunnel handshake" and "Inside the tunnel").
//
// Blue connects to red. Both present a self-made certificate whose only
// purpose is to carry an Ed25519 key and prove possession of it in the
// TLS 1.3 handshake: red's carries its tunnel key, blue's its machine key. No
// certificate authority is involved, and names in these certificates are
// ignored. Each side learns the other's key from the handshake itself.
//
// Inside the TLS connection run multiplexed streams. Red opens every stream;
// blue opens none, and red closes any stream blue tries to open. The first
// stream is the control stream, which carries Messages. Every later stream
// carries one browser connection: it starts with one line giving the
// browser's address, followed by the browser's bytes untouched.
//
// Neither side trusts the other. Red is assumed hostile by blue: everything
// blue reads from the tunnel is bounded in size, in number and in time. A
// blue is assumed hostile by red in the same way.
package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/cmdruid/portalgun/internal/signed"
)

// Protocol is the tunnel's protocol name in the TLS handshake. Red tells a
// tunnel from a browser by it and by the server name. The number at its end
// is the tunnel's own format version.
const Protocol = "portalgun-tunnel/1"

const (
	// MaxMessage is the longest control message, in bytes (SPEC §6,
	// "Proposed for phase O", O-11). It leaves room for the envelope of a
	// grant of grant.MaxGrant bytes: base64 of 512,000 bytes is 682,667,
	// and the envelope and the message add a few hundred
	// (TestLargestGrantFitsAMessage).
	MaxMessage = 720_000
	// MaxAddressLine is the longest opening line of a browser stream,
	// including its line feed.
	MaxAddressLine = 64
)

// Config holds the tunnel's timers and limits. A zero field takes its
// default. Tests set them in milliseconds.
type Config struct {
	// KeepAlive is how often a side with nothing to send sends a keep-alive.
	// Default 30 s. It must be below DeadAfter; a value that is not is
	// replaced by a third of DeadAfter.
	KeepAlive time.Duration
	// DeadAfter is how long a side waits, with nothing at all arriving,
	// before it declares the tunnel dead. Anything received counts as proof
	// of life. Default 90 s.
	DeadAfter time.Duration
	// HandshakeTimeout bounds the TLS handshake, the first control message,
	// and the opening line of each browser stream. Default 15 s.
	HandshakeTimeout time.Duration
	// MaxStreams is the most browser streams blue holds open at once; red's
	// further streams are refused until one closes. Default 1000.
	MaxStreams int
	// WindowMemory is the most bytes red grants in receive windows on one
	// tunnel, its streams' initial windows included (SPEC §11, "Proposed
	// for phase P", P-C15): what blue may send that red has not yet read.
	// Red's Open refuses a stream whose initial window does not fit
	// (ErrMemory), and windows stop growing. Default 128 MiB. Blue ignores
	// it.
	WindowMemory int
	// ExcessMemory is the most bytes one tunnel's streams hold beyond the
	// bytes their windows count, at red and at blue (P-C15b, ledger.go): the
	// rounding of the library's buffers, its bookkeeping for each frame, and
	// the unread bytes of streams whose window the library has given back.
	// Past it the streams that hold the most are reset. Default
	// WindowMemory/8, 16 MiB.
	ExcessMemory int
	// Memory is the budget for receive windows, and their excess, that all
	// of one red process's tunnels share (P-C15). Red's caller makes one
	// with NewMemory and gives the same one to every Accept. Nil sets no
	// limit beyond each tunnel's own. Blue ignores it.
	Memory *Memory
	// Coalesce is how long a write of less than 16 KiB on a browser stream
	// waits to go out with the writes that follow it, so that a browser or
	// a service writing a byte at a time does not send a frame for each
	// (SPEC §11, "Proposed for phase P", P-C15a). A write goes out at once
	// when nothing went out in the last Coalesce. Close sends what waits.
	// Default 2 ms; a negative value sends every write at once.
	Coalesce time.Duration
}

// The reasons a tunnel is not set up or a message is refused. Errors from
// this package wrap one of these, or are the underlying network error. None
// contains bytes received from the other side.
var (
	// ErrHandshake: the TLS handshake did not give TLS 1.3, the tunnel's
	// protocol, and an Ed25519 key from the other side.
	ErrHandshake = errors.New("tunnel: handshake did not meet the tunnel's requirements")
	// ErrUnknownPortal: red does not know the key blue presented.
	ErrUnknownPortal = errors.New("tunnel: machine key is not in any grant")
	// ErrStatement: red did not send its statement first, or the statement
	// was refused by the check blue was given.
	ErrStatement = errors.New("tunnel: no acceptable tunnel statement")
	// ErrMessage: a control message is too long, is not in the one accepted
	// spelling, or is of a type the receiving side does not take.
	ErrMessage = errors.New("tunnel: control message refused")
	// ErrClosed: the tunnel is closed or was declared dead.
	ErrClosed = errors.New("tunnel: closed")
	// ErrAddress: the browser's address given to Open is not one an opening
	// line can carry: it is not valid, or it has a zone.
	ErrAddress = errors.New("tunnel: not an address an opening line can carry")
	// ErrMemory: Open found no room for a new stream's receive window in
	// the tunnel's WindowMemory or in the shared Memory. Nothing was sent
	// to blue, and the tunnel and its other streams carry on.
	ErrMemory = errors.New("tunnel: no room for another stream's window")
)

// Identity is a key with the self-made certificate that carries it.
type Identity struct {
	key  ed25519.PrivateKey
	cert []byte
	pub  signed.PublicKey
}

// NewIdentity makes the certificate for key. It refuses a key of the wrong
// length.
func NewIdentity(key ed25519.PrivateKey) (*Identity, error) {
	return newIdentity(key)
}

// Public returns the identity's public key.
func (id *Identity) Public() signed.PublicKey {
	return id.pub
}

// MessageType says what a control message is.
type MessageType string

// The control messages.
const (
	// TypeStatement, red to blue: the tunnel statement's envelope. It is the
	// first message red sends, and red sends it again when it changes.
	TypeStatement MessageType = "statement"
	// TypeGrant, red to blue: the envelope of blue's grant, on connecting and
	// whenever it changes.
	TypeGrant MessageType = "grant"
	// TypeHello, blue to red: the first message blue sends. It carries
	// nothing.
	TypeHello MessageType = "hello"
	// TypeReport, blue to red: the envelope of a signed report, which red
	// relays and cannot alter.
	TypeReport MessageType = "report"
	// TypeDisplaced, red to blue: a second tunnel from blue's key has
	// replaced this one, which red is about to close (SPEC §5, "reconnection
	// and displacement"). It carries nothing.
	TypeDisplaced MessageType = "displaced"
	// TypeChallenge, blue to red: one value (ValueLength characters of the
	// base64url alphabet) for the machine's wildcard's challenge name.
	TypeChallenge MessageType = "challenge"
	// TypeChallengeServed, red to blue: the same value, once red's responder
	// answers with it.
	TypeChallengeServed MessageType = "challenge-served"
	// TypeChallengeWithdraw, blue to red: the same value, which red stops
	// answering with.
	TypeChallengeWithdraw MessageType = "challenge-withdraw"
)

// ValueLength is the length of a challenge value: 43 characters.
const ValueLength = 43

// Message is one control message. A statement, a grant and a report carry
// Envelope; a hello and a displaced message carry nothing. A challenge, a challenge-served and a challenge-withdraw
// carry Value and nothing else.
type Message struct {
	Type     MessageType     `json:"type"`
	Envelope json.RawMessage `json:"envelope,omitempty"`
	Value    string          `json:"value,omitempty"`
}

// Red is red's end of a tunnel to one blue. Its methods are safe for
// use by several goroutines.
type Red struct {
	impl *redSession
}

// Accept sets up red's end on conn, a connection whose TLS hello asked for
// the tunnel. The caller has read that hello to route the connection, so conn
// must give those bytes again before anything new.
//
// Accept completes the TLS handshake with id's certificate, requiring
// TLS 1.3, the tunnel's Protocol and a certificate from blue carrying an
// Ed25519 key (ErrHandshake otherwise). It then asks known whether that key
// belongs to a machine, and closes the connection without sending anything
// more if not (ErrUnknownPortal). Only then does it start the multiplexer,
// open the control stream and send statement, the envelope of red's tunnel
// statement, as the first message. Accept does not wait for blue's hello.
//
// Accept gives up, and closes conn, if ctx ends or the handshake takes longer
// than cfg.HandshakeTimeout. On any error conn is closed.
func Accept(ctx context.Context, conn net.Conn, id *Identity, statement []byte, known func(signed.PublicKey) bool, cfg Config) (*Red, error) {
	cfg = cfg.withDefaults()
	if id == nil || known == nil {
		_ = conn.Close()
		return nil, ErrHandshake
	}
	body, err := encodeMessage(Message{Type: TypeStatement, Envelope: statement})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancel()
	live := &liveConn{Conn: conn}
	tc := tls.Server(live, redTLS(id))
	key, err := handshake(ctx, tc)
	if err != nil {
		_ = live.Close()
		return nil, err
	}
	if !known(key) {
		_ = live.Close()
		return nil, ErrUnknownPortal
	}
	s, err := startRed(ctx, tc, live, key, frame(body), cfg)
	if err != nil {
		return nil, err
	}
	return &Red{impl: s}, nil
}

// PortalKey returns the key blue proved in the handshake.
func (r *Red) PortalKey() signed.PublicKey {
	return r.impl.portal
}

// Send sends a control message to blue. Red may send a statement, a grant, a
// displaced message or a challenge-served; anything else is refused with ErrMessage and is not sent.
// A send not done by ctx's deadline returns an error wrapping
// context.DeadlineExceeded, whether or not ctx has yet noticed its deadline
// passing; if part of the message was written, the tunnel is closed and the
// error also wraps ErrClosed.
func (r *Red) Send(ctx context.Context, m Message) error {
	return r.impl.send(ctx, m, redSends)
}

// Receive returns blue's next control message. Blue may send a hello, a report, a
// challenge or a challenge-withdraw. A message of another type, or one that does not decode, closes the
// tunnel and is reported as ErrMessage. After the tunnel ends Receive returns
// an error wrapping ErrClosed.
func (r *Red) Receive(ctx context.Context) (Message, error) {
	return r.impl.receive(ctx)
}

// Open opens a stream for one browser connection and writes its opening
// line, which gives browser, the browser's address. What the caller then
// writes reaches blue untouched. A stream's deadlines behave as the standard
// library's connections' do: a missed one is reported as a net.Error whose
// Timeout and Temporary methods both return true, and the stream stays
// usable. Flow control is per stream: a stream whose other end does not read
// does not slow any other. An open not done by ctx's deadline returns an
// error wrapping context.DeadlineExceeded, whether or not ctx has yet noticed
// its deadline passing. An open that finds no room for the stream's receive
// window returns ErrMemory at once, having sent nothing (Config.WindowMemory,
// Config.Memory); the window is given back when the stream is closed or
// reset, by either side, or the tunnel ends.
func (r *Red) Open(ctx context.Context, browser netip.AddrPort) (net.Conn, error) {
	return r.impl.open(ctx, browser)
}

// Done is closed when the tunnel has ended: closed by either side, broken, or
// declared dead. Every stream is closed with it.
func (r *Red) Done() <-chan struct{} {
	return r.impl.done()
}

// Close ends the tunnel and every stream on it. It may be called more than
// once.
func (r *Red) Close() error {
	return r.impl.close()
}

// Blue is blue's end of a tunnel. Its methods are safe for use by several
// goroutines.
type Blue struct {
	impl *blueSession
}

// Dial sets up blue's end on conn, a connection to red's address.
//
// Dial completes the TLS handshake with id's certificate and serverName,
// which is the tunnel's name, requiring TLS 1.3, the tunnel's Protocol and a
// certificate from red carrying an Ed25519 key (ErrHandshake otherwise). It
// starts the multiplexer, waits for red to open the control stream, and reads
// one message, which must be a statement. It hands that statement's envelope
// and the key red proved in this handshake to verify. If red sends anything
// else first, sends nothing in time, or verify returns an error, Dial closes
// the connection and returns an error wrapping ErrStatement (and verify's
// error). Until verify has returned nil, Dial acts on nothing else from red
// and accepts no other stream. It then sends a hello, and
// returns.
//
// Dial gives up, and closes conn, if ctx ends or the steps above take longer
// than cfg.HandshakeTimeout. On any error conn is closed.
func Dial(ctx context.Context, conn net.Conn, serverName string, id *Identity, verify func(statement []byte, redKey signed.PublicKey) error, cfg Config) (*Blue, error) {
	cfg = cfg.withDefaults()
	if id == nil || verify == nil {
		_ = conn.Close()
		return nil, ErrHandshake
	}
	if _, err := encodeMessage(Message{Type: TypeHello}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancel()
	live := &liveConn{Conn: conn}
	tc := tls.Client(live, blueTLS(id, serverName))
	key, err := handshake(ctx, tc)
	if err != nil {
		_ = live.Close()
		return nil, err
	}
	s, err := startBlue(ctx, tc, live, key, verify, cfg)
	if err != nil {
		return nil, err
	}
	return &Blue{impl: s}, nil
}

// RedKey returns the key red proved in the handshake.
func (b *Blue) RedKey() signed.PublicKey {
	return b.impl.red
}

// Statement returns the envelope of the statement that verify accepted.
func (b *Blue) Statement() []byte {
	return append([]byte(nil), b.impl.statement...)
}

// Send sends a control message to red. Blue may send a report, a challenge or a
// challenge-withdraw; anything else
// is refused with ErrMessage and is not sent. Its deadline is reported as
// Red.Send's is.
func (b *Blue) Send(ctx context.Context, m Message) error {
	return b.impl.send(ctx, m, blueSends)
}

// Receive returns red's next control message. Red may send a grant, a
// statement, a displaced message or a challenge-served. A message of another type, or one that does not decode, closes
// the tunnel and is reported as ErrMessage. After the tunnel ends Receive
// returns an error wrapping ErrClosed.
func (b *Blue) Receive(ctx context.Context) (Message, error) {
	return b.impl.receive(ctx)
}

// Accept returns the next browser stream, after reading its opening line, and
// the browser's address from that line. The line is taken only as an address
// and a port: a stream whose line is longer than MaxAddressLine, is not
// exactly an address and port as netip.AddrPort writes them followed by a
// line feed, or does not arrive within cfg.HandshakeTimeout, is closed and
// Accept goes on to the next. The returned connection's RemoteAddr is the
// browser's address, and its deadlines behave as Red.Open describes. After
// the tunnel ends Accept returns an error wrapping ErrClosed.
func (b *Blue) Accept(ctx context.Context) (net.Conn, netip.AddrPort, error) {
	return b.impl.accept(ctx)
}

// Done is closed when the tunnel has ended. Every stream is closed with it.
func (b *Blue) Done() <-chan struct{} {
	return b.impl.done()
}

// Close ends the tunnel and every stream on it. It may be called more than
// once.
func (b *Blue) Close() error {
	return b.impl.close()
}
