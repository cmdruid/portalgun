// Package blue is the private end: it dials its red, takes its grant,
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
	"io"
	"log/slog"
	"net"
	"net/netip"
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

// Config is what a blue runs with.
type Config struct {
	// State is the machine's state directory. Init must have been run on it.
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
	// WildcardAuthority is the second certificate authority, the one at
	// which SetupWildcard opened the second account (LoadWildcardConfig),
	// or the zero value if the state directory holds no second account.
	// The wildcard's certificate is issued under that account only when
	// the grant names it (grant.Grant.WildcardIssuer). Run refuses to start
	// if its directory is not the one the state directory records.
	WildcardAuthority Authority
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
	// AccountFile returns the machine's account file, in the form of
	// /etc/passwd, which says whether a number still belongs to a name's
	// account (SPEC §6). Nil means /etc/passwd itself, read with a limit of
	// 1 MiB.
	AccountFile func() ([]byte, error)
	// UID returns blue's own account number, which may make links for
	// every link name. Nil means the process's effective account.
	UID func() uint32
	// Rand is the source of random bytes for links, sessions and their
	// identifiers. Nil means crypto/rand.Reader.
	Rand io.Reader
	// AlarmEvery is how often blue looks at the alarm's conditions that
	// depend on time passing. Zero means one minute.
	AlarmEvery time.Duration
	// FloorEvery is how often blue writes its time floor's value to its
	// state directory while it runs; it is written once more when Run ends.
	// A restart therefore loses at most the time blue was down plus
	// FloorEvery. Zero means one minute.
	FloorEvery time.Duration
	// RefusalWriteEvery is the least time between two writes of the memory
	// file for refusals, and between two log lines for them (SPEC §4): a
	// stream of refusals is counted at once, in the reports too, and
	// written and logged at most once in each such interval, and when Run
	// ends. Zero means five seconds.
	RefusalWriteEvery time.Duration
	// LinksEvery is how often blue removes the links and sessions that are
	// no longer live, closes the connections of the sessions that ended so,
	// and saves the links if they changed, a session's last activity
	// included (SPEC §6: saved at least once a minute). They are saved once
	// more when Run ends. The same pass removes the requests for names
	// that have lapsed (seven days by blue's time). Zero means 15 seconds.
	LinksEvery time.Duration
	// AccountsEvery is how often blue reads the account file for the
	// mappings' accounts (SPEC §8, "Proposed: the owner is checked at every
	// connection"): a mapping whose account's name or number changed ends;
	// while the file cannot be read no random name is served and none
	// ends. It is read once before blue serves. Zero means 15 seconds, the
	// links' pass's own default.
	AccountsEvery time.Duration

	// Reconnection (SPEC §5, "reconnection and displacement"). Zero means
	// the value given; a negative value is treated as zero.

	// ReconnectMin is the first delay before connecting again. Zero means
	// one second.
	ReconnectMin time.Duration
	// ReconnectMax is the longest delay, and the delay after a
	// displacement. Zero means 60 seconds. It is never less than
	// ReconnectMin.
	ReconnectMax time.Duration
	// ReconnectReset is how long a tunnel must have stayed up to put the
	// delay back to ReconnectMin. Zero means one minute.
	ReconnectReset time.Duration
	// DisplacedRun is how many displacements in a row raise the alarm and
	// keep blue to the longest delay. Zero means three.
	DisplacedRun int
	// DisplacedCalm is how long a tunnel must have stayed up for the
	// displacements before it not to count as in a row with those after it.
	// Zero means ten minutes.
	DisplacedCalm time.Duration

	// Certificates (SPEC §5, "renewal and retry, as the library allows").
	// Zero means the value given; a negative value is treated as zero.

	// RenewWhenLeft is the fraction of a certificate's lifetime left when
	// it is renewed, unless the authority's renewal information says sooner.
	// Zero, or anything not between 0 and 1, means 0.5.
	RenewWhenLeft float64
	// CertCheckEvery is how often the certificate library looks for
	// certificates to renew. Zero means one hour.
	CertCheckEvery time.Duration
	// CertsAtOnce is how many names may be in their first attempt to obtain
	// a certificate at once; the others wait their turn, in ascending order.
	// Zero means three.
	CertsAtOnce int
	// CertRestartEvery is the least time between two restarts of one name's
	// attempts, which start the library's delays again, when a tunnel comes
	// up or a grant arrives. Zero means 15 minutes.
	CertRestartEvery time.Duration
	// CertUrgentEvery is how often the renewal of a certificate with less
	// than two days left, still failing, is restarted. Zero means four hours.
	CertUrgentEvery time.Duration
	// ChallengeWait is how long blue waits, once it has sent a wildcard's
	// challenge value up the tunnel, for red to confirm it is served; then
	// the attempt fails. Measured on Clock's steady time. Zero means ten
	// seconds.
	ChallengeWait time.Duration

	// The data path's limits (SPEC §11). Zero means the value in the table
	// of §11; a negative value is treated as zero.

	// HandshakeLimit is how long a browser's TLS handshake may take, from
	// the moment red opens its stream. Zero means 15 seconds.
	HandshakeLimit time.Duration
	// HeaderLimit is how long a request's headers may take to arrive. Zero
	// means 15 seconds.
	HeaderLimit time.Duration
	// IdleLimit is how long a connection may wait for its next request.
	// Zero means two minutes.
	IdleLimit time.Duration
	// MaxHeaderBytes is the most a request's headers may hold. Zero means
	// 64 kB.
	MaxHeaderBytes int
	// ServiceWait is how long blue waits for a service to begin its answer
	// once the request has been sent; then it answers 504. Zero means 120
	// seconds.
	ServiceWait time.Duration
	// BodyRate and BodyWindow are the slowest request body accepted: each
	// BodyWindow of time spent waiting for the browser must bring at least
	// BodyWindow × BodyRate bytes (BodyRate in bytes a second). Zero means
	// 1000 bytes a second and 30 seconds.
	BodyRate   int
	BodyWindow time.Duration
	// ChallengeHandshakeLimit is how long a handshake whose hello offers the
	// certificate-challenge protocol alone (the authority's validation,
	// which is through in well under a second) may take, from the moment
	// red opens its stream; the deadline is shortened to it as soon as the
	// hello is read. Zero means 5 seconds.
	ChallengeHandshakeLimit time.Duration
	// MaxStreams is the most streams one HTTP/2 connection may have open
	// at once. Zero means 100.
	MaxStreams int
	// WriteStall is how long a response may go without making progress:
	// when no piece of it (at most 4 kB) can be written to the
	// browser's stream (HTTP/2) or connection (HTTP/1.1) for that long, the
	// stream is reset or the connection closed. It is not a limit on how
	// long a response may take: one that keeps moving is never cut. It is
	// also how long an HTTP/2 connection may go without writing a byte
	// while it has something to write. Zero means 30 seconds.
	WriteStall time.Duration
	// PingTimeout is how long an HTTP/2 connection waits for the answer to
	// the ping it sends after IdleLimit with nothing received; unanswered,
	// the connection is closed. Zero means 15 seconds.
	PingTimeout time.Duration
	// MaxRequests is the most requests in flight in the machine at once,
	// across all names and connections; a WebSocket counts while it is
	// open. One more is answered 503 by blue. Zero means 1000.
	MaxRequests int
	// MaxKeyRequests is the most requests by key in flight at once for one
	// name (SPEC §6, "Proposed for phase K"), counted once the key is
	// checked and the request has passed its route, so that a request
	// without a live key takes no place. One more is answered 503 by blue;
	// MaxRequests stands above it. Zero means 250.
	MaxKeyRequests int
	// SendTimeout is how long the sending of one report may take; a send
	// that does not complete in it ends the tunnel, and blue connects again
	// by its ordinary rule. Zero means 10 seconds.
	SendTimeout time.Duration

	// The owner of a destination (SPEC §8, "Proposed: the owner is checked
	// at every connection"): before blue sends anything on a connection to
	// a port with an owner, forwarded or opened to judge a register or a
	// map, it asks the kernel for the socket at the other end of that very
	// connection.

	// PeerOf answers that question for blue's connection from local (its
	// own end) to remote (127.0.0.1 and the port). Nil means this
	// machine's kernel, asked by netlink (NETLINK_SOCK_DIAG); an error
	// refuses the connection.
	PeerOf func(local, remote netip.AddrPort) (Peer, error)
	// DialPort connects to 127.0.0.1 on a port for the check of register
	// and map (never for a forwarded request); the connection's LocalAddr
	// must be a *net.TCPAddr. Nil means a real TCP connection.
	DialPort func(ctx context.Context, port int) (net.Conn, error)
	// PortWait is how long that connection may take to open; then nothing
	// takes connections on the port and the request is refused. Zero means
	// two seconds, the limit of a forwarded request's connection too.
	PortWait time.Duration

	// Sockets (SPEC §6, "Proposed for phase K"): a name's destination may be
	// a Unix socket, <name>.sock in blue's directory of sockets. Before blue
	// sends anything on a connection to one, it looks at the file and asks
	// the kernel who accepted the connection.

	// SocketDir is the directory of sockets. Empty means
	// /run/portal-blue-sockets (sockpath.DefaultDir).
	SocketDir string
	// GroupFile returns the machine's group file, in the form of
	// /etc/group, which must give the directory's group no member but blue's
	// account. Nil means /etc/group itself, read with a limit of 1 MiB. It
	// is read, with AccountFile, at start, when a grant brings a socket
	// entry while the directory has not passed, and every AccountsEvery.
	GroupFile func() ([]byte, error)
	// ProtectedSymlinks returns the kernel's setting fs.protected_symlinks,
	// in the form of /proc/sys/fs/protected_symlinks, which must be 1 for
	// the directory of sockets to pass: a connection to a socket follows a
	// link, and the setting keeps another account's link in the sticky
	// directory from being followed. Nil means that file itself. It is read
	// with GroupFile.
	ProtectedSymlinks func() ([]byte, error)
	// UnixPeerOf answers the kernel's question about the Unix socket whose
	// inode is ino: its state, the inode of its peer and its owner's
	// number. Nil means this machine's kernel, asked by netlink
	// (NETLINK_SOCK_DIAG); an error refuses the connection. limit is how
	// long the question may take, by the machine's clock: what is left of
	// the connection's wait for acceptance, and never less than a tenth of
	// a second. A question not answered within it must return an error
	// that wraps os.ErrDeadlineExceeded: the connection is refused with its
	// own reason and raises "kernel slow" rather than "owner unknown".
	UnixPeerOf func(ino uint32, limit time.Duration) (UnixSocket, error)
	// SocketUIDs, for a test only, plays a second account with one real
	// one, as a user namespace would: each account number that blue reads
	// of a socket destination, the file's owner (lstat) and the owner of
	// the process accepting on it (UnixPeerOf), is passed through it before
	// it is judged. The directory of sockets and blue's own account are
	// read as they are. Nil means the numbers as read.
	SocketUIDs func(uid uint32) uint32

	// ConfirmAfter is how long after blue last served a link's
	// confirmation page a confirmation of it counts. One that comes sooner,
	// or for a link whose page blue has not served since it started, is
	// answered with the page again, which is thereby served again, and
	// changes nothing: a double-click begun on another site, whose first
	// click sends the tab to a link, cannot land its second on the button.
	// Measured on the machine's steady clock, as the data path's limits
	// are. Zero means one second.
	ConfirmAfter time.Duration
}

// limits are the data path's limits with the defaults filled in.
type limits struct {
	handshake, header, idle time.Duration
	maxHeaderBytes          int
	serviceWait             time.Duration
	bodyRate                int64
	bodyWindow              time.Duration
	challengeHandshake      time.Duration
	maxStreams              int
	writeStall, pingTimeout time.Duration
	maxRequests             int
	confirmAfter            time.Duration
	maxKeyRequests          int
}

// The defaults of SPEC §11, and of the limits this version adds to them.
const (
	defaultHandshakeLimit          = 15 * time.Second
	defaultHeaderLimit             = 15 * time.Second
	defaultIdleLimit               = 2 * time.Minute
	defaultMaxHeaderBytes          = 64 << 10
	defaultServiceWait             = 120 * time.Second
	defaultBodyRate                = 1000
	defaultBodyWindow              = 30 * time.Second
	defaultChallengeHandshakeLimit = 5 * time.Second
	defaultMaxStreams              = 100
	defaultWriteStall              = 30 * time.Second
	defaultPingTimeout             = 15 * time.Second
	defaultMaxRequests             = 1000
	defaultMaxKeyRequests          = 250
	defaultSendTimeout             = 10 * time.Second
	defaultConfirmAfter            = time.Second
)

func orDefault[T time.Duration | int](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

func (c Config) limits() limits {
	return limits{
		handshake:      orDefault(c.HandshakeLimit, defaultHandshakeLimit),
		header:         orDefault(c.HeaderLimit, defaultHeaderLimit),
		idle:           orDefault(c.IdleLimit, defaultIdleLimit),
		maxHeaderBytes: orDefault(c.MaxHeaderBytes, defaultMaxHeaderBytes),
		serviceWait:    orDefault(c.ServiceWait, defaultServiceWait),
		bodyRate:       int64(orDefault(c.BodyRate, defaultBodyRate)),
		bodyWindow:     orDefault(c.BodyWindow, defaultBodyWindow),

		challengeHandshake: orDefault(c.ChallengeHandshakeLimit, defaultChallengeHandshakeLimit),
		maxStreams:         orDefault(c.MaxStreams, defaultMaxStreams),
		writeStall:         orDefault(c.WriteStall, defaultWriteStall),
		pingTimeout:        orDefault(c.PingTimeout, defaultPingTimeout),
		maxRequests:        orDefault(c.MaxRequests, defaultMaxRequests),
		maxKeyRequests:     orDefault(c.MaxKeyRequests, defaultMaxKeyRequests),
		confirmAfter:       orDefault(c.ConfirmAfter, defaultConfirmAfter),
	}
}

// sendTimeout is SendTimeout with its default filled in.
func (c Config) sendTimeout() time.Duration {
	return orDefault(c.SendTimeout, defaultSendTimeout)
}

// Keys are a machine's public halves, which the admin registers at pairing.
type Keys struct {
	// Machine is the machine's key, which it proves to red.
	Portal signed.PublicKey
	// CertificateKeyFingerprint is the SHA-256 of the certificate key's
	// public half in its SubjectPublicKeyInfo form, as base64url. Every
	// certificate the machine obtains carries this key.
	CertificateKeyFingerprint string
}

// ErrNoKeys is returned when a state directory holds no machine keys.
var ErrNoKeys = errors.New("blue: state directory has no keys; run setup")

// Init makes a machine's keys in dir: its Ed25519 machine key and its ECDSA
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

// Blue is a running blue. Its methods are safe for use by several
// goroutines.
type Blue struct {
	impl *portal
}

// New checks cfg, loads the keys, and returns a machine that has not yet
// connected.
func New(cfg Config) (*Blue, error) {
	p, err := newPortal(cfg)
	if err != nil {
		return nil, err
	}
	return &Blue{impl: p}, nil
}

// Run connects to red and serves until ctx ends, connecting again whenever
// the tunnel could not be set up or has ended. It returns nil when ctx ends,
// and an error only if it cannot start at all: when it has already been
// called, or the certificate source cannot be made.
//
// Reconnecting (SPEC §5, "reconnection and displacement"). The first attempt
// is made at once. Before each later one blue waits a random time between
// half the delay and all of it. The delay starts at ReconnectMin and doubles
// after each attempt up to ReconnectMax; a tunnel that stayed up for
// ReconnectReset puts it back to ReconnectMin. A dial that fails, a handshake
// that fails, a statement refused and a tunnel that ends all count alike.
// What blue has lives across attempts: the grant in force, the memory, the
// certificates in hand (served again as soon as a tunnel is back), the alarm
// and its checks. While there is no tunnel, Overview says so and no report
// is sent; one is sent as soon as a tunnel is back.
//
// Displacement. When red says on a tunnel that another tunnel from blue's
// key has replaced it, blue counts it (in the memory and in its reports),
// ends that tunnel, and waits ReconnectMax (randomised as above) before the
// next attempt. DisplacedRun displacements with no tunnel lasting
// DisplacedCalm between them raise the alarm, and from then on every wait is
// ReconnectMax until a tunnel has lasted DisplacedCalm. Blue never stops
// trying: red's word costs a wait and nothing more. A tunnel that ends
// without that message is not a displacement.
//
// Connections no longer served. When a name stops being served (a grant
// accepted no longer holds it, or changes its entry's port or mode, or the
// grant in force expires by blue's time), blue closes the browser
// connections open for it at once, WebSocket connections included, and the
// requests in flight on them end. Other names' connections are untouched.
//
// Connecting. Blue dials TunnelAddr and sets up the tunnel (tunnel.Dial) with
// its machine key. The statement red presents is accepted only if it opens as
// a Statement under AdminKey, parses, names TunnelName as its address, names
// as its key the very key red proved in the handshake, and passes
// grant.AcceptStatement against the statement blue last accepted.
//
// The grant. Blue acts on a grant message only if it opens as a Grant under
// AdminKey, parses, carries blue's own machine key, names TunnelName, and
// passes grant.AcceptGrant against the grant blue last accepted. A grant that
// fails is ignored and the one in force stays. An accepted grant replaces the
// one in force in one step.
//
// Time. Blue judges both by its own time, which is the later of its wall
// clock and its time floor (grant.Floor), never the wall clock alone. Each
// acceptance raises the floor to the accepted signing time, but never past
// blue's own time (grant.RaisedFloor): something signed up to two minutes
// ahead is accepted, and does not move blue's time ahead.
//
// Memory. What blue last accepted of each (serial number, hash, oldest
// format, and the grant's signing time), its time floor, the last refusal
// and the count of refusals are kept in the state directory and written
// before an acceptance takes effect, together with the accepted grant's or
// statement's envelope, each in a file of its own. A machine that is stopped
// and started again therefore still refuses a lower serial number, and puts
// back in force the grant it last accepted, if it has not expired, without
// waiting for red. If a file cannot be written, a grant or statement that
// passed every check still takes effect (a grant with what it ends ended,
// a statement with the handshake going on), and is recorded by the
// periodic pass once it can be (SPEC §6, "Before phase B is built", item 9,
// as changed by the owner on 2026-11-14): until then the "memory unsaved"
// alarm lasts, and a restart brings back what was recorded before it until
// red sends it again. A refusal is
// recorded in the same file, with its reason as a short fixed text. The very
// grant in force, or statement held, delivered again is accepted and costs
// nothing: no write, no log line, no report.
//
// Every write of the memory carries the time floor's value at that moment.
// The floor is also written every FloorEvery and when Run ends, so a restart
// loses at most the time blue was down plus FloorEvery. A refusal is counted
// at once, but written and logged at most once every RefusalWriteEvery, and
// when Run ends.
//
// The memory also holds when the state was created (set once, from blue's
// time, by the first New on a state directory, or on one whose memory was
// written before blue kept it) and how many alarms blue has raised.
//
// Reports. Blue sends red a report, signed with its machine key, of the whole
// of its state (grant.Report): once when the tunnel is up, every ReportEvery,
// and within ReportSoon of any change in what a report holds (a grant or a
// statement accepted or refused, a certificate attempt begun, obtained or
// failed, an alarm raised), never two closer together than ReportSoon. A
// report that would not pass grant.Report's own rules is not sent. One
// goroutine sends reports; nothing else waits for it.
//
// Reports hold the grant in force (none when it has expired, or was never
// accepted) and the statement blue holds on file.
//
// The alarm. Blue raises its alarm when the grant it last accepted was
// signed more than eight days ago by blue's time (or, having never accepted
// one, the state was created that long ago); when it refuses a grant or a statement; when its
// wall clock is behind the time floor; and when a served name's certificate
// has less than two days left or three attempts in a row have failed. The
// links kind is raised when the links file could not be read at start
// ("links unread"), a change to the links could not be saved ("links
// unsaved"), or a name's account no longer holds its number ("links account
// <name>", once for the name until a new grant is accepted). The grant kind
// ("memory unsaved") is raised while the grant in force or the statement held is not recorded. Each kind (for
// certificates each name, for links each detail) is raised when its cause appears and
// every 24 hours while it lasts, never twice within an hour; the conditions
// that depend on time passing are looked at every AlarmEvery. Each raising
// is a log entry, one call of Alarm, one more on the count of alarms in the
// memory, and a report.
//
// Expiry. A grant in force stops being in force when blue's time reaches its
// expiry: from then blue serves none of its names, at the handshake and for
// requests alike, until a later grant is accepted.
//
// What is served. Blue serves the static and fixed entries of its grant, of
// the four modes, whose destination is a port or a socket, and the random
// names while they are mapped. Any other entry is not served, as if it were
// absent, and blue says so in its log.
//
// Key names (SPEC §6, "Proposed for phase K"). On a name whose mode holds
// key, a request whose request-target, as the client sent it, is "/", a live
// key of the name, the route's path byte for byte and an optional query is
// a program's: with one of the route's methods, no upgrade, and a declared
// body length at most the route's largest (else 411 or 413, before the body
// is read), it is forwarded with the route's path, the raw query,
// X-Portalgun-Key and X-Portalgun-Payload, without Referer, and its answer
// carries Referrer-Policy: no-referrer. Any other request on a key name gets
// one fixed 404 and reaches no service; on a name with both ways in it is
// judged as on a link name. NewKey, Keys, RevokeKey and RevokeKeys are the
// control socket's key requests; in this version keys are kept in memory.
//
// Sockets. A destination that is a socket is <name>.sock in SocketDir. The
// directory and the account files are judged at start, when a grant brings
// a socket entry while they have not passed, and every AccountsEvery; while
// they do not pass every request to a socket is refused with 502 and "owner
// unknown" is raised. Each connection to a socket is made only once its file
// is a socket of the name's account, in the directory's group, closed to
// others, and is used only once the kernel shows it accepted by a process of
// that account, as for a port.
//
// Link names (SPEC §6). On a static link name every path under
// /.portalgun/ is blue's own and never reaches the service: GET or HEAD of
// /.portalgun/link?t=<token> shows a confirmation page for a usable link,
// and changes nothing; a POST of its form counts one use, saves it, makes a
// session and answers 303 to / with the session cookie; anything else
// there is answered by blue. Every other request needs a live session of
// the name: it is forwarded with X-Portalgun-Link, X-Portalgun-Payload and
// X-Portalgun-Session set by blue, and without one blue answers 401 with
// X-Portalgun-Answer: session-required and closes the connection. POST
// /.portalgun/logout ends the request's session and expires its cookie. A
// confirmation in a browser that has a session of the name replaces it.
// Links and sessions are kept in the state directory, by the hash of their
// secrets alone. A link made or a use counted is saved before it takes
// effect; one that cannot be saved does not happen (a confirmation is then
// answered 503, as it is when the name has its 1024 live sessions or there
// are no random bytes). An ending (a revocation, a sign-out, a session
// replaced, expiry or idleness) takes effect at once, saved or not; one not
// saved raises the alarm. Whenever a session ends, every browser connection
// that carried a request of it is closed at once, WebSockets and streamed
// answers included. Every LinksEvery blue removes what is no longer live and
// saves the links if they changed, sessions' last activity included.
// NewLink, Links, RevokeLink and RevokeLinks are the control socket's link
// requests.
//
// Requests for names (SPEC §6, "A name's account"). Register and
// CancelRequest are the control socket's register and register-cancel.
// Pending requests are kept in the state directory, each saved before it
// is made, and carried in every report; a report follows at once when one
// is made, withdrawn, lapses (seven days by blue's time, found by the pass
// every LinksEvery) or arrives (a grant accepted that serves its name). A
// requests file that cannot be read at start raises the alarm ("requests
// unread") and blue starts with none.
//
// Certificates. For each name it serves, blue obtains a certificate from the
// Authority, with the given profile, answering the TLS-ALPN challenge through
// the tunnel and by no other route: blue opens no listener that anything
// beyond its own machine can reach. Every certificate uses the certificate
// key from Init. Certificates and the authority account are kept under the
// state directory. Nothing shared between two machines in one process is used:
// no package-level defaults of the certificate library.
//
// Browsers. Each stream red opens is a browser's TLS connection. Blue reads
// the server name from its hello; if it is not a valid name
// (names.FromHandshake) that the grant in force serves, blue closes the
// stream with nothing written, as red closes what it refuses. Otherwise it
// completes TLS with that
// name's certificate, offering HTTP/2 and HTTP/1.1, or answers the
// authority's challenge for that name.
//
// Requests. A request's host (the authority in HTTP/2) must be the name of
// its connection's handshake (names.FromHost equal to the handshake's name);
// otherwise blue answers 421 and forwards nothing. CONNECT gets 405, and a
// request with an Upgrade header that is not a WebSocket's (a GET over
// HTTP/1.1 whose Upgrade header is the one word "websocket" and whose
// Connection header names "upgrade") gets 400. A request that passes is
// forwarded to 127.0.0.1 at the entry's port, by plain HTTP, with the host
// that was checked and the response streamed as it arrives. Blue dials the
// address 127.0.0.1 itself, never a name.
//
// On the way blue removes every request header whose name, in lower case and
// with each "_" read as "-", is "forwarded" or "x-real-ip" or begins
// "x-forwarded-" or "x-portalgun-", and sets X-Forwarded-For to the browser's
// address that red gave, and X-Forwarded-Proto to "https". It adds nothing
// else to a request and nothing to an answer: no Via, no Server, and no
// content type for an answer the service sent without one. A service's 101
// passes only in answer to a WebSocket upgrade, and only to WebSocket.
//
// Blue's own answers are fixed texts, each logged with the name (if it passed
// the name rules) and the rule: 502 when the service cannot be reached, 504
// when it has not begun to answer within ServiceWait, and 408 (closing an
// HTTP/1 connection, ending an HTTP/2 stream) for a request body slower than
// BodyRate over BodyWindow of time spent waiting for the browser. The other
// limits of Config hold for each browser connection.
//
// What a browser can make blue hold is bounded too: at most MaxStreams
// streams on one HTTP/2 connection and MaxRequests requests in flight in the
// machine (one more is answered 503, logged at most once a second); a
// response that makes no progress for WriteStall is ended (its stream reset,
// its HTTP/1.1 connection closed); an HTTP/2 connection with nothing
// received for IdleLimit is pinged, and closed if the ping is not answered
// within PingTimeout. A handshake whose hello offers the challenge protocol
// alone must end within ChallengeHandshakeLimit. A hello for a name blue
// does not serve gets nothing: the stream is closed with no byte written.
func (b *Blue) Run(ctx context.Context) error {
	return b.impl.run(ctx)
}

// Status is what a machine remembers and would report.
type Status struct {
	// Grant and Statement are what the machine last accepted of each, which
	// orders what it accepts next; the zero value means none. The grant
	// last accepted need not be in force (Overview says which is), and is
	// not what a report holds when it is not.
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
	// Displacements counts the times red said, since the state was
	// created, that another tunnel from this machine's key had replaced
	// this machine's.
	Displacements uint64
	// StateCreated is when the state was created, by blue's time, in
	// seconds since 1970.
	StateCreated int64
}

// Status returns the machine's memory as it now stands.
func (b *Blue) Status() Status {
	return b.impl.status()
}

// Serving returns the names blue is serving with a certificate in hand, in
// ascending order.
func (b *Blue) Serving() []names.Name {
	return b.impl.serving()
}

// RefusedHandshakes counts the handshakes blue has closed at its gate, with
// nothing sent, since it was made: a server name it does not serve. A name
// red refuses itself never reaches blue and is not counted.
func (b *Blue) RefusedHandshakes() uint64 {
	return b.impl.refusedHandshakes.Load()
}
