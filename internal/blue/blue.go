// Package blue is the private end: it dials its red portal, takes its grant,
// obtains the certificates for its names, ends TLS for the browsers that red
// passes on, and forwards their requests to services on the same machine
// (SPEC §4, §5, §10).
//
// Blue trusts its grant, once checked, and nothing else that arrives: red is
// assumed hostile, and so is every browser.
package blue

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// Authority says which certificate authority blue uses.
type Authority struct {
	// DirectoryURL is the authority's ACME directory.
	DirectoryURL string
	// Roots verifies the authority's own HTTPS endpoints. Nil means the
	// system's roots.
	Roots *x509.CertPool
	// Profile is the certificate profile to ask for; "shortlived" in
	// ordinary use (SPEC §5).
	Profile string
}

// Config is what a blue portal runs with.
type Config struct {
	// State is the portal's state directory. Init must have been run on it.
	State *state.Dir
	// TunnelAddr is where to connect, "host:port". In ordinary use it is the
	// tunnel's name and port 443.
	TunnelAddr string
	// TunnelName is the tunnel's name, "tunnel.<zone>": the server name blue
	// asks for, and the address a statement must carry.
	TunnelName names.Name
	// AdminKey verifies the statement and the grant. It comes from the
	// invite.
	AdminKey signed.PublicKey
	// Authority is the certificate authority.
	Authority Authority
	// Tunnel holds the tunnel's timers.
	Tunnel tunnel.Config
	// Clock is the clock blue's own rules read. Nil means the machine's.
	Clock clock.Clock
	// DialContext connects to TunnelAddr. Nil means a plain TCP connection.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Log receives blue's own account of what it did. Nil discards it. Blue
	// logs names only after they have been checked, and never logs a request
	// or anything a client or red sent.
	Log *slog.Logger
	// Alarm is called once for each alarm blue raises, with one line of
	// plain text: "portal-blue alarm: <kind>", followed for some kinds by a
	// fixed word or a name from the grant. Blue calls it from a goroutine of
	// its own, one call at a time, never while it holds a lock, with a
	// context that ends when Run returns; Run waits for a call under way to
	// return. Nil means the alarm is only logged.
	Alarm func(ctx context.Context, line string)
	// ReportEvery is how often blue reports with nothing changed. Zero means
	// five minutes. It is never less than ReportSoon.
	ReportEvery time.Duration
	// ReportSoon is how soon after a change blue reports it, and the least
	// time between two reports. Zero means ten seconds.
	ReportSoon time.Duration
	// AlarmEvery is how often blue looks at the alarm's conditions that
	// depend on time passing. Zero means one minute.
	AlarmEvery time.Duration
}

// Keys are a portal's public halves, which the admin registers at pairing.
type Keys struct {
	// Portal is the portal's key, which it proves to red.
	Portal signed.PublicKey
	// CertificateKeyFingerprint is the SHA-256 of the certificate key's
	// public half in its SubjectPublicKeyInfo form, as base64url. Every
	// certificate the portal obtains carries this key.
	CertificateKeyFingerprint string
}

// ErrNoKeys is returned when a state directory holds no portal keys.
var ErrNoKeys = errors.New("blue: state directory has no keys; run init")

// Init makes a portal's keys in dir: its Ed25519 portal key and its ECDSA
// P-256 certificate key, each written once, in a sub-directory apart from
// state that changes. If the keys already exist Init changes nothing and
// returns them. Opening the account with the certificate authority is left to
// the first certificate.
func Init(dir *state.Dir) (Keys, error) {
	return initKeys(dir)
}

// LoadKeys returns the public halves of the keys in dir, or ErrNoKeys.
func LoadKeys(dir *state.Dir) (Keys, error) {
	return loadKeys(dir)
}

// Blue is a running blue portal. Its methods are safe for use by several
// goroutines.
type Blue struct {
	impl *portal
}

// New checks cfg, loads the keys, and returns a portal that has not yet
// connected.
func New(cfg Config) (*Blue, error) {
	p, err := newPortal(cfg)
	if err != nil {
		return nil, err
	}
	return &Blue{impl: p}, nil
}

// Run connects to red and serves until ctx ends or the tunnel does. It
// returns nil if ctx ended, and otherwise the reason the tunnel ended.
// (Reconnecting, with its delays, is added in a later step.)
//
// Connecting. Blue dials TunnelAddr and sets up the tunnel (tunnel.Dial) with
// its portal key. The statement red presents is accepted only if it opens as
// a Statement under AdminKey, parses, names TunnelName as its address, names
// as its key the very key red proved in the handshake, and passes
// grant.AcceptStatement against the statement blue last accepted.
//
// The grant. Blue acts on a grant message only if it opens as a Grant under
// AdminKey, parses, carries blue's own portal key, names TunnelName, and
// passes grant.AcceptGrant against the grant blue last accepted. A grant that
// fails is ignored and the one in force stays. An accepted grant replaces the
// one in force in one step.
//
// Time. Blue judges both by its own time, which is the later of its wall
// clock and its time floor (grant.Floor), never the wall clock alone. Each
// acceptance raises the floor to the accepted signing time.
//
// Memory. What blue last accepted of each (serial number, hash, oldest
// format), its time floor, the last refusal and the count of refusals are
// kept in the state directory and written before an acceptance takes effect.
// A portal that is stopped and started again therefore still refuses a lower
// serial number, and its floor does not go back. If that file cannot be
// written, the grant or statement is refused: blue never acts on something
// it could not record. A refusal is recorded in the same file, with its
// reason as a short fixed text.
//
// The memory also holds when the state was created (set once, from blue's
// time, by the first New on a state directory, or on one whose memory was
// written before blue kept it) and how many alarms blue has raised.
//
// Reports. Blue sends red a report, signed with its portal key, of the whole
// of its state (grant.Report): once when the tunnel is up, every ReportEvery,
// and within ReportSoon of any change in what a report holds (a grant or a
// statement accepted or refused, a certificate attempt begun, obtained or
// failed, an alarm raised), never two closer together than ReportSoon. A
// report that would not pass grant.Report's own rules is not sent. One
// goroutine sends reports; nothing else waits for it.
//
// The alarm. Blue raises its alarm when the grant in force was signed more
// than eight days ago by blue's time (or, with none in force, the state was
// created that long ago); when it refuses a grant or a statement; when its
// wall clock is behind the time floor; and when a served name's certificate
// has less than two days left or three attempts in a row have failed. Each
// kind (for certificates, each name) is raised when its cause appears and
// every 24 hours while it lasts, never twice within an hour; the conditions
// that depend on time passing are looked at every AlarmEvery. Each raising
// is a log entry, one call of Alarm, one more on the count of alarms in the
// memory, and a report.
//
// Expiry. A grant in force stops being in force when blue's time reaches its
// expiry: from then blue serves none of its names, at the handshake and for
// requests alike, until a later grant is accepted.
//
// What is served. In this step blue serves the static entries of its grant
// whose mode is open. Any other entry is not served, as if it were absent,
// and blue says so in its log.
//
// Certificates. For each name it serves, blue obtains a certificate from the
// Authority, with the given profile, answering the TLS-ALPN challenge through
// the tunnel and by no other route: blue opens no listener that anything
// beyond its own machine can reach. Every certificate uses the certificate
// key from Init. Certificates and the authority account are kept under the
// state directory. Nothing shared between two portals in one process is used:
// no package-level defaults of the certificate library.
//
// Browsers. Each stream red opens is a browser's TLS connection. Blue reads
// the server name from its hello; if it is not a valid name
// (names.FromHandshake) that the grant in force serves, blue ends the
// handshake without a certificate. Otherwise it completes TLS with that
// name's certificate, offering HTTP/2 and HTTP/1.1, or answers the
// authority's challenge for that name.
//
// Requests. A request's host (the authority in HTTP/2) must be the name of
// its connection's handshake (names.FromHost equal to the handshake's name);
// otherwise blue answers 421 and forwards nothing. A request that passes is
// forwarded to 127.0.0.1 at the entry's port, by plain HTTP, with the host
// unchanged and the response streamed as it arrives. Blue dials the address
// 127.0.0.1 itself, never a name. If the service cannot be reached blue
// answers 502.
func (b *Blue) Run(ctx context.Context) error {
	return b.impl.run(ctx)
}

// Status is what a portal remembers and would report.
type Status struct {
	// Grant and Statement are what the portal last accepted of each; the
	// zero value means none.
	Grant     grant.Accepted
	Statement grant.Accepted
	// Floor is the time floor's value, in seconds since 1970; 0 if none.
	Floor int64
	// Refused counts the grants and statements refused since the state was
	// created.
	Refused uint64
	// LastRefusal is the most recent of them, or nil.
	LastRefusal *grant.Refusal
	// Alarms counts the alarms raised since the state was created.
	Alarms uint64
	// StateCreated is when the state was created, by blue's time, in
	// seconds since 1970.
	StateCreated int64
}

// Status returns the portal's memory as it now stands.
func (b *Blue) Status() Status {
	return b.impl.status()
}

// Serving returns the names blue is serving with a certificate in hand, in
// ascending order.
func (b *Blue) Serving() []names.Name {
	return b.impl.serving()
}
