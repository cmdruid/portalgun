// Package red is the public end: it accepts connections on port 443, reads
// the name each asks for, and passes the connection, still encrypted, to the
// blue that holds the name (SPEC §4, §10).
//
// Red terminates TLS for nothing but the tunnel itself. It never sees a
// browser's traffic in the clear and holds no key that could read it. What it
// knows comes from the file the admin pushes: the tunnel statement for its
// own key and the grants of its blue machines.
//
// Every connection is from a stranger and every blue may be hostile.
// Nothing a client sends is logged or used before it has been checked: a
// server name is handled only as a names.Name.
package red

import (
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// Config is what a red is started with.
type Config struct {
	// TunnelName is the tunnel's own name, "tunnel.<zone>". A connection
	// asking for it with the tunnel's protocol is a blue's.
	TunnelName names.Name
	// AdminKey verifies the statement and the grants.
	AdminKey signed.PublicKey
	// Key is red's tunnel key.
	Key ed25519.PrivateKey
	// HelloTimeout is how long a new connection has to send its TLS hello.
	// Default 10 s (SPEC §11).
	HelloTimeout time.Duration
	// OpenTimeout is how long red waits for a blue to take the
	// stream it opens for a browser's connection. A connection whose
	// stream is not open in time is closed with nothing sent. Default 10 s.
	OpenTimeout time.Duration
	// SendTimeout is how long one grant or statement sent to a blue
	// may take. A machine that does not take it in time has its tunnel
	// closed; it reconnects and is sent what is current then. Default 10 s.
	SendTimeout time.Duration
	// ReportGap is the least time, by Clock's measured time, between two
	// reports red handles from one tunnel. A report sooner after the last
	// one handled is dropped unread and counted, and the count is logged
	// when the tunnel ends. Default 1 s (SPEC §11); it may not be negative.
	ReportGap time.Duration

	// The connection limits (SPEC §11, "A full house"). Each is the default
	// when zero; none may be negative. A source is one IPv4 address or one
	// IPv6 /64. A connection is waiting until its hello has been read; it
	// is then a browser's connection, or a blue's tunnel in its
	// handshake, and a tunnel that is up counts nowhere.
	//
	// MaxConns counts waiting connections and browsers' connections
	// together. Default 2000. Browsers' connections may fill it only up to
	// MaxConns - Reserve, and one over that is closed. Default 200; it must
	// be smaller than MaxConns. When MaxConns is full, the connection that
	// has waited longest for its hello is closed for the new one. One
	// source may have MaxWaitingPerSource waiting, default 8; beyond that,
	// its own longest-waiting connection is closed for the new one.
	MaxConns, Reserve, MaxWaitingPerSource int
	// MaxPerSource counts a source's browsers' connections, from when the
	// hello is read. Default 100.
	MaxPerSource int
	// MaxPerPortal, MaxPerName and MaxPerNameSource count a browser's
	// connection once its hello has been read and its name found in a
	// grant. Default 1000, 200 and 20. A challenge handshake, whose hello
	// offers "acme-tls/1" and no other protocol, is counted toward none of
	// them but toward its name's challenge places instead:
	// MaxChallengesPerName, default 8, of which one source may hold
	// MaxChallengesPerNameSource, default 3. A challenge handshake is never
	// refused for these: when its source already holds its most for the
	// name, that source's oldest for the name is closed for the new one;
	// when the name's are then full, the name's oldest is.
	MaxPerPortal, MaxPerName, MaxPerNameSource, MaxChallengesPerName int
	MaxChallengesPerNameSource                                       int
	// MaxTunnelHandshakes and MaxTunnelHandshakesPerSource count the
	// tunnels in their handshake, in all and from one source, apart from
	// MaxConns and MaxPerSource. Default 64 and 4. When either is full, the
	// one longest in its handshake (for the source's limit, that source's)
	// is closed for the new one.
	MaxTunnelHandshakes, MaxTunnelHandshakesPerSource int
	// TunnelBurst and TunnelEvery are the pace of tunnels for one machine
	// key ("Proposed for phase P", P-C16): TunnelBurst tunnels, default 4,
	// then one every TunnelEvery by Clock's measured time, default 15 s.
	// The pace is checked once the machine has proven its key in the
	// handshake; a tunnel over it is closed then, before red sends it
	// anything or displaces the machine's live tunnel, and such refusals
	// are logged at most once a minute in all. Neither may be negative.
	TunnelBurst int
	TunnelEvery time.Duration

	// Tunnel holds the tunnel's timers.
	Tunnel tunnel.Config
	// Log receives red's own account of what it did. Nil discards it. Red
	// logs names only after they have been checked, and never logs bytes a
	// client sent.
	Log *slog.Logger
	// Clock gives the time for the notes red keeps about each machine (when
	// it was last connected). Nil is the system's.
	Clock clock.Clock
	// DNSAddr is the address, "host:port", on which red answers DNS questions
	// for the challenge names under its zone, over UDP and TCP. Empty means no
	// listener. The listener is open while Serve runs, whether or not any
	// grant in force holds a wildcard. A port of 0 is one the system picks; Red's
	// DNSAddr says which. Without an address, a file whose grants hold a
	// wildcard is logged once as one whose wildcards cannot get
	// certificates.
	DNSAddr string
	// The DNS listener's limits (SPEC §8, "The responder's limits"). Each is
	// the default when zero; none may be negative. A source is one IPv4
	// address, or over UDP one IPv6 /64 and over TCP one IPv6 /48.
	//
	// DNSRate is how many questions a second one source has answered,
	// default 20, over UDP and over TCP apart, each counted in a table of at
	// most DNSRateSources sources, default 4096, whose least recently heard
	// is forgotten for a new one. A source new to the UDP table while it is
	// full of sources heard within the last second starts with its second
	// spent. Over the rate a UDP question gets a truncated answer with no
	// records, and a TCP connection is closed.
	DNSRate, DNSRateSources int
	// DNSAnswerBudget is how many full answers at a challenge name all UDP
	// sources together are given a second, default 100; beyond it a UDP
	// question gets the truncated answer.
	DNSAnswerBudget int
	// DNSMaxTCP and DNSMaxTCPPerSource are how many TCP connections the
	// listener holds at once, in all and from one source: default 256 and 4.
	// A connection beyond either is closed with nothing sent. Each is closed
	// if its first question has not come whole within DNSTCPFirst by the
	// clock, default 1 s, and after DNSTCPLife, default 5 s, or
	// DNSTCPQuestions questions, default 8, whichever comes first.
	DNSMaxTCP, DNSMaxTCPPerSource, DNSTCPQuestions int
	DNSTCPFirst, DNSTCPLife                        time.Duration
	// OnNote, if not nil, is called after the notes of a machine in the file
	// changed: its tunnel came up or ended, or a report was kept. It is
	// called with no lock held, from the goroutine that saw the change, and
	// must return quickly; the service uses it to note which records to
	// write. It must not call back into Red.
	OnNote func(key signed.PublicKey)
	// RelayTest is for test worlds only, and nil in every program: it lets
	// the CONNECT relay reach an authority on loopback (relay.go).
	RelayTest *RelayTest
}

// ErrNoFile is returned by Serve if no pushed file has been loaded.
var ErrNoFile = errors.New("red: no pushed file loaded")

// Red is a running red. Its methods are safe for use by several
// goroutines.
type Red struct {
	impl *state
}

// New checks cfg and returns a red that holds no file yet.
func New(cfg Config) (*Red, error) {
	s, err := newState(cfg)
	if err != nil {
		return nil, err
	}
	return &Red{impl: s}, nil
}

// Load checks a pushed file as grant.OpenPushed does, with the admin's key
// and red's own. If the whole file is refused, Load returns the error and red
// carries on with the file it had. Otherwise the new file replaces the old in
// one step, and Load returns what was taken from it, including the grants
// left out.
//
// The change takes effect at once. A connected machine whose grant changed is
// sent the new one, and the new statement if that changed. A tunnel whose
// machine is no longer in the file is closed. Connections for a name its
// machine's grant no longer covers are closed, and new ones refused.
//
// Load judges form only: it applies no rule of time or order. The service
// applies those (grant.AcceptPushed) and then calls LoadJudged.
// Only tests read it: the tests of red and test/e2e.
func (r *Red) Load(pushed []byte) (*grant.Pushed, error) {
	return r.impl.load(pushed)
}

// ErrNotJudged is returned by LoadJudged for a file with no statement, or
// whose statement names another tunnel key than red's.
var ErrNotJudged = errors.New("red: not a judged file for this red")

// LoadJudged puts in force a file that has already been judged: p is what
// grant.OpenPushed returned for it, with this red's keys, after whatever
// further rules the caller applied (the service applies grant.AcceptPushed).
// Exactly p.Grants are taken: a grant the judgement left out does not come
// back. It takes effect as Load's change does. It returns ErrNotJudged, and
// changes nothing, if p has no statement or the statement does not name
// red's own key.
func (r *Red) LoadJudged(p *grant.Pushed) error {
	return r.impl.loadJudged(p)
}

// Serve accepts connections from ln until ctx ends or ln fails, and handles
// each as described below. It returns ErrNoFile at once if nothing has been
// loaded. When ctx ends it closes ln, every tunnel and every connection, and
// returns nil once they are gone.
//
// For each connection red reads the TLS hello, without answering it, within
// HelloTimeout. The connection is closed, with nothing sent, if the hello
// does not arrive in time, is not a TLS hello, or names no server; or if the
// server name is not a valid name (names.FromHandshake).
//
//   - If the name is TunnelName: the hello must offer tunnel.Protocol, and
//     red then completes the tunnel handshake (tunnel.Accept), accepting only
//     a key that is the PortalKey of a grant in the file and within its pace
//     (TunnelBurst, TunnelEvery). A browser asking
//     for the tunnel's name is closed. Once the tunnel is up red sends the
//     machine its grant. A second tunnel from the same key replaces the first,
//     which is closed. Red reads the machine's control messages for as long as
//     the tunnel lives; a tunnel that ends, for any reason, takes its browser
//     connections with it.
//   - Otherwise red finds the grant that covers the name (Grant.Lookup): the
//     grant whose static or fixed entry holds it exactly, else the grant
//     whose wildcard portal is the name with its first label removed, so
//     that red forwards any name one label under a wildcard portal without
//     knowing it exists, and counts it as the portal's name in every
//     per-name limit. If
//     none does, or its machine has no tunnel, the connection is closed. If
//     one does, red opens a stream to that machine (Red.Open on the tunnel,
//     with the client's address) and copies bytes both ways, starting with
//     the hello it read, until either side closes; then it closes both.
//
// Red never stops reading a tunnel because a browser is slow, and one slow
// connection does not slow another.
//
// Each connection is held to the limits of Config. One that would exceed a
// limit is closed with nothing sent, as every refusal is, once its hello has
// been read; where a full limit makes room by closing the oldest waiting
// connection or tunnel handshake, that one is closed with nothing sent. A
// TCP connection gets keep-alive probes after 60 s of silence, every
// 15 s, and is ended after 4 go unanswered.
func (r *Red) Serve(ctx context.Context, ln net.Listener) error {
	return r.impl.serve(ctx, ln)
}

// Connected reports whether the machine with this key has a tunnel up.
// Only tests read it: the tests of red and test/e2e.
func (r *Red) Connected(portal signed.PublicKey) bool {
	return r.impl.connected(portal)
}

// DNSAddr returns the address red's DNS listener is bound to, or "" while it
// is not open.
// Only tests read it: the tests of red and test/e2e.
func (r *Red) DNSAddr() string {
	return r.impl.dnsAddr()
}

// DNSCounts returns how many DNS questions red has answered, refused and
// dropped, and how many it turned away for its limits, by reason, since it
// was made. These counts are the only account of single questions: none is
// logged.
// Only tests read it: the tests of red and test/e2e.
func (r *Red) DNSCounts() DNSCounts {
	return r.impl.dnsCounts.load()
}
