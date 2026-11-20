package red

// The CONNECT relay on port 80 ("Proposed for phase P", D-12): red's side.
//
// THE WIRE, exactly. Blue's side (its ACMEIssuer.HTTPProxy) and red's side
// meet here and nowhere else.
//
// The request. Blue's HTTP transport, given the proxy URL
// "http://<key>:<m>.<nonce>.<signature>@<gateway address>:80", sends on a
// new TCP connection to the gateway's port 80:
//
//	CONNECT <host>:443 HTTP/1.1\r\n
//	Host: <host>:443\r\n
//	User-Agent: <anything>\r\n
//	Proxy-Authorization: Basic <base64(<key> ":" <m> "." <nonce> "." <signature>)>\r\n
//	\r\n
//
//   - The request target is exactly "<host>:443": <host> is a name in
//     canonical form (names.Parse: lower case letters, digits, hyphens and
//     dots, no trailing dot, no port of its own, not an address in brackets),
//     then ":443", the port written exactly so. Nothing else: no scheme, no
//     path, no user information.
//   - Headers other than Proxy-Authorization are not read (Host, User-Agent
//     and any others are ignored); no body is read.
//   - Proxy-Authorization appears exactly once. Its value is "Basic", one
//     space, then the standard base64 (RFC 4648 §4, with "=" padding, the
//     encoding Go's transport writes) of the ASCII bytes
//     "<key>:<m>.<nonce>.<signature>", in that one spelling, at most 256
//     bytes in all:
//   - <key> is the machine's tunnel key as the pushed file spells it (the
//     grant's "portal_key"): its 32 Ed25519 public-key bytes as base64url
//     without padding, 43 characters;
//   - <m> is the unix minute the machine signed in, floor(unix seconds /
//     60), in decimal: digits only, one to ten of them, no sign, no leading
//     zero (0 is "0");
//   - <nonce> is 16 bytes blue drew from crypto/rand for this one
//     credential, written as base64url without padding, 22 characters;
//   - <signature> is the 64-byte Ed25519 signature, by that key, over the
//     ASCII bytes
//
//     portalgun-relay|<host>|<m>|<nonce>
//
//     with <host> exactly as in the request target (without ":443"), and <m>
//     and <nonce> exactly as in the credential, no newline; written as
//     base64url without padding, 86 characters.
//     Example: host "acme-v02.api.letsencrypt.org" at unix time
//     1795000000 (minute 29916666), with the nonce of the 16 bytes 0, 1, …
//     15 ("AAECAwQFBgcICQoLDA0ODw"), signs the 76 bytes
//     "portalgun-relay|acme-v02.api.letsencrypt.org|29916666|AAECAwQFBgcICQoLDA0ODw".
//     The key whose Ed25519 seed is the bytes 1, 2, … 32 is
//     "ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ"; its signature and the
//     header are relayVectorSig and relayVectorHeader (TestRelaySignedBytes).
//
// Red takes <m> only within five of its own minute (|<m> − red's minute| ≤
// 5, the 300 s of clockSlack), checked before any signature work, and then
// verifies exactly one signature. A credential is taken once: red keeps the
// (key, nonce) of each credential whose signature verified for as long as
// its minute can pass (relaySeen), and refuses the same pair again.
//
// The answers. Every refusal is the status below, the headers
// "Connection: close", "Content-Type: text/plain; charset=utf-8" and
// "Content-Length", for 407 also `Proxy-Authenticate: Basic
// realm="portalgun-relay"`, and the body "<word>\n"; red then closes the
// connection, having dialled nothing. Red checks, cheapest first, and the
// first that fails answers. Every refusal before a valid signature of a
// machine in the pushed file in force is the one answer "407 credential",
// whatever failed, so that a stranger cannot learn which machines red
// knows, which hosts their grants list, or whether red relays at all; the
// word logged (in parentheses) keeps the reason:
//
//	407 credential  (relay) this port 80 relays nothing (no red behind it, or no pushed
//	                file in force)
//	407 credential  (target) the target is not "<host>:443" with <host> a name in
//	                canonical form
//	407 credential  (credential) Proxy-Authorization missing, repeated, not "Basic ", not
//	                base64 in its one spelling, over 256 bytes, or not
//	                "<43-character key>:<m>.<22-character nonce>.<86-character signature>"
//	                with <m> as above
//	407 credential  (machine) the key is no machine's in the pushed file in force
//	407 credential  (host) <host> is not in that machine's grant's "authorities"
//	407 credential  (minute) <m> is more than five from red's own minute
//	407 credential  (signature) the signature does not verify over
//	                "portalgun-relay|<host>|<m>|<nonce>"
//	407 credential  (replay) a credential of this machine with this nonce was taken before
//	429 limit       the machine has 4 relays open, or red 64 in all, or the machine has
//	                opened 64 within the hour (64, then one each 56.25 s), or red keeps
//	                as many nonces as it may (relaySeenPerMachine, relaySeenMax)
//	502 dial        <host> did not resolve, or every address it resolved to is refused by
//	                the address rule (not public, red's own (its interfaces', the one the
//	                request arrived on, and its DNS address), or not port 443), or the
//	                connect did not succeed within 10 s
//
// On success red answers exactly the 19 bytes "HTTP/1.1 200 OK\r\n\r\n" and
// from then on copies bytes both ways, unread and unlogged (they are TLS,
// end to end with the authority), until either side closes, 60 s pass with no
// byte either way, 10 minutes pass in all, either direction passes 4 MiB, or
// the machine's grant leaves the file in force or stops listing <host>; then
// it closes both connections. Any bytes blue sent after the request head and
// before the answer are relayed first.
//
// A request that is not CONNECT gets port 80's other answers, unchanged
// (redirect.go). A CONNECT request is handled before port 80's rule against
// credentials over plain HTTP. The request head's size (8 kB) and its read
// deadline (HeaderTimeout, 10 s) are port 80's, as is the count of
// connections (redirect.go): a relay holds its port-80 connection's place, in
// all and for its source, for its whole life.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// The words of the relay's refusals, logged; relayAnswerWord says which is
// sent as the body.
const (
	relayRefuseOff        = "relay"
	relayRefuseTarget     = "target"
	relayRefuseCredential = "credential"
	relayRefuseMachine    = "machine"
	relayRefuseHost       = "host"
	relayRefuseMinute     = "minute"
	relayRefuseSignature  = "signature"
	relayRefuseReplay     = "replay"
	relayRefuseLimit      = "limit"
	relayRefuseDial       = "dial"
)

// relayAnswerWord is the word a refusal logged as word answers with: limit
// and dial, which come only after a machine's signature verified, as
// themselves; every other refusal, each before that, as
// relayRefuseCredential. It is a pure function.
func relayAnswerWord(word string) string {
	switch word {
	case relayRefuseLimit, relayRefuseDial:
		return word
	}
	return relayRefuseCredential
}

// relayStatus is the status of each word answered (relayAnswerWord).
func relayStatus(word string) int {
	switch word {
	case relayRefuseLimit:
		return http.StatusTooManyRequests
	case relayRefuseDial:
		return http.StatusBadGateway
	}
	return http.StatusProxyAuthRequired
}

// relayAnswer is the whole answer to a relay red takes.
const relayAnswer = "HTTP/1.1 200 OK\r\n\r\n"

// relaySignPrefix begins the bytes a machine signs.
const relaySignPrefix = "portalgun-relay|"

// The sizes of a credential: the header's value at most, a key's, a
// nonce's and a signature's text exactly, and a nonce's bytes. The longest
// credential is 226 bytes.
const (
	relayCredentialMax = 256
	relayKeyText       = 43
	relayNonceText     = 22
	relayNonceSize     = 16
	relaySignatureText = 86
	relayMinuteDigits  = 10
)

// relayNonce is the nonce of one credential.
type relayNonce [relayNonceSize]byte

// RelayTest changes the relay for a test world. It is never set by a
// program: no flag, file or environment variable reaches it, and
// ServiceConfig has no field that carries it.
type RelayTest struct {
	// Admit, if not nil, admits an address the public-address rule would
	// refuse (loopback, for an authority on loopback); it is asked about the
	// address actually being connected to.
	Admit func(netip.Addr) bool
	// Port, if not zero, is the one port a target may name and red dials,
	// instead of 443.
	Port uint16
	// Ports are further ports a target may name, each dialled as named: a
	// second test authority on a port of its own.
	Ports []uint16
	// Idle, Life and MaxBytes, if not zero, replace relayIdle, relayLife and
	// relayMaxBytes.
	Idle, Life time.Duration
	MaxBytes   int64
}

// relayRun is the limits one relay runs under.
type relayRun struct {
	port       uint16
	more       []uint16 // RelayTest.Ports
	idle, life time.Duration
	maxBytes   int64
	admit      func(netip.Addr) bool
}

func relayRunOf(t *RelayTest) relayRun {
	run := relayRun{port: relayPort, idle: relayIdle, life: relayLife, maxBytes: relayMaxBytes}
	if t == nil {
		return run
	}
	if t.Port != 0 {
		run.port = t.Port
	}
	if t.Idle > 0 {
		run.idle = t.Idle
	}
	if t.Life > 0 {
		run.life = t.Life
	}
	if t.MaxBytes > 0 {
		run.maxBytes = t.MaxBytes
	}
	run.admit = t.Admit
	run.more = t.Ports
	return run
}

// forTarget is run with the port target names, when that is one of a test
// world's further ports (RelayTest.Ports); otherwise run as it is.
func (run relayRun) forTarget(target string) relayRun {
	i := strings.LastIndexByte(target, ':')
	if i < 0 || len(run.more) == 0 {
		return run
	}
	for _, p := range run.more {
		if target[i+1:] == strconv.Itoa(int(p)) {
			run.port = p
			return run
		}
	}
	return run
}

// relayAsk is a relay request as parsed: who asks, for where, in which
// minute, with which nonce, with what proof. Nothing in it has been checked
// against the file, the clock or the nonces taken.
type relayAsk struct {
	host   string // a name in canonical form
	key    signed.PublicKey
	minute int64
	nonce  relayNonce
	sig    []byte // 64 bytes
}

// parseRelayAsk reads a CONNECT request's target, exactly as sent, and its
// Proxy-Authorization values. port is the one port the target may name. It
// returns the request, or the refusal word: relayRefuseTarget or
// relayRefuseCredential. It is a pure function; its refusals never carry
// the input.
func parseRelayAsk(target string, auth []string, port uint16) (relayAsk, string) {
	if len(target) > names.MaxLen+6 {
		return relayAsk{}, relayRefuseTarget
	}
	i := strings.LastIndexByte(target, ':')
	if i < 0 || target[i+1:] != strconv.Itoa(int(port)) {
		return relayAsk{}, relayRefuseTarget
	}
	host := target[:i]
	if _, err := names.Parse(host); err != nil {
		return relayAsk{}, relayRefuseTarget
	}
	ask, ok := parseRelayCredential(auth)
	if !ok {
		return relayAsk{}, relayRefuseCredential
	}
	ask.host = host
	return ask, ""
}

// parseRelayCredential reads the Proxy-Authorization values of a relay
// request: exactly one, "Basic " and the base64 of
// "<key>:<m>.<nonce>.<signature>" in its one spelling, at most
// relayCredentialMax bytes. It returns the request without its host.
func parseRelayCredential(auth []string) (relayAsk, bool) {
	if len(auth) != 1 || len(auth[0]) > relayCredentialMax {
		return relayAsk{}, false
	}
	b64, ok := strings.CutPrefix(auth[0], "Basic ")
	if !ok {
		return relayAsk{}, false
	}
	enc := base64.StdEncoding.Strict()
	raw, err := enc.DecodeString(b64)
	if err != nil || enc.EncodeToString(raw) != b64 {
		return relayAsk{}, false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || len(user) != relayKeyText {
		return relayAsk{}, false
	}
	mText, rest, ok := strings.Cut(pass, ".")
	if !ok {
		return relayAsk{}, false
	}
	nonceText, sigText, ok := strings.Cut(rest, ".")
	if !ok || len(nonceText) != relayNonceText || len(sigText) != relaySignatureText {
		return relayAsk{}, false
	}
	m, ok := parseMinute(mText)
	if !ok {
		return relayAsk{}, false
	}
	key, err := signed.ParsePublicKey(signed.Ed25519, user)
	if err != nil {
		return relayAsk{}, false
	}
	nb, ok := signed.DecodeText(nonceText)
	if !ok || len(nb) != relayNonceSize {
		return relayAsk{}, false
	}
	sig, ok := signed.DecodeText(sigText)
	if !ok || len(sig) != ed25519.SignatureSize {
		return relayAsk{}, false
	}
	return relayAsk{key: key, minute: m, nonce: relayNonce(nb), sig: sig}, true
}

// parseMinute reads a minute in its one spelling: one to relayMinuteDigits
// decimal digits, no leading zero but in "0" itself.
func parseMinute(s string) (int64, bool) {
	if s == "" || len(s) > relayMinuteDigits || (s[0] == '0' && len(s) > 1) {
		return 0, false
	}
	var m int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		m = m*10 + int64(s[i]-'0')
	}
	return m, true
}

// relayMessage is the bytes a machine signs to ask for a relay to host in
// the unix minute m with nonce.
func relayMessage(host string, m int64, nonce relayNonce) []byte {
	return []byte(relaySignPrefix + host + "|" + strconv.FormatInt(m, 10) + "|" + signed.EncodeText(nonce[:]))
}

// unixMinute is floor(unix seconds / 60) of t.
func unixMinute(t time.Time) int64 {
	s := t.Unix()
	m := s / 60
	if s%60 < 0 {
		m--
	}
	return m
}

// relayInWindow reports whether the minute m a request names is within
// relayMinuteSlack of now, red's own minute. It is a pure function.
func relayInWindow(m, now int64) bool {
	return m >= now-relayMinuteSlack && m <= now+relayMinuteSlack
}

// relayVerify reports whether ask's signature is its key's over the request
// for its host, minute and nonce: exactly one Ed25519 check. It is a pure
// function.
func relayVerify(ask relayAsk) bool {
	pub, ok := signed.DecodeText(ask.key.String())
	if !ok || len(pub) != ed25519.PublicKeySize || ask.key.Algorithm() != signed.Ed25519 {
		return false
	}
	return ed25519.Verify(pub, relayMessage(ask.host, ask.minute, ask.nonce), ask.sig)
}

// relayRange is one range of addresses the relay never connects to, with the
// word logged for it.
type relayRange struct {
	prefix netip.Prefix
	word   string
}

// relayRanges is the table of ranges the relay refuses, first match wins
// (narrower ranges before the wider ones that hold them). IPv6 outside
// 2000::/3, the global unicast space, is refused as well (relayAddress), so
// the IPv6 rows below 2000::/3 only name what is refused anyway.
func relayRanges() []relayRange {
	rows := []struct{ p, word string }{
		// IPv4.
		{"0.0.0.0/8", "unspecified"}, // "this network", 0.0.0.0 among it
		{"10.0.0.0/8", "private"},
		{"100.64.0.0/10", "cgnat"},
		{"127.0.0.0/8", "loopback"},
		{"169.254.0.0/16", "link-local"},
		{"172.16.0.0/12", "private"},
		{"192.0.0.0/24", "protocol"}, // IETF protocol assignments
		{"192.0.2.0/24", "documentation"},
		{"192.88.99.0/24", "6to4"}, // the 6to4 relays' anycast
		{"192.168.0.0/16", "private"},
		{"198.18.0.0/15", "benchmarking"},
		{"198.51.100.0/24", "documentation"},
		{"203.0.113.0/24", "documentation"},
		{"224.0.0.0/4", "multicast"},
		{"240.0.0.0/4", "reserved"}, // 255.255.255.255 among it
		// IPv6.
		{"::/128", "unspecified"},
		{"::1/128", "loopback"},
		{"::ffff:0:0/96", "mapped"},
		{"64:ff9b::/96", "nat64"},
		{"64:ff9b:1::/48", "nat64"},
		{"100::/64", "discard"},
		{"2001::/32", "teredo"},
		{"2001:2::/48", "benchmarking"},
		{"2001:db8::/32", "documentation"},
		{"2001::/23", "protocol"}, // IETF protocol assignments, Teredo among them
		{"2002::/16", "6to4"},
		{"3fff::/20", "documentation"},
		{"fc00::/7", "private"},
		{"fe80::/10", "link-local"},
		{"fec0::/10", "site-local"},
		{"ff00::/8", "multicast"},
	}
	out := make([]relayRange, len(rows))
	for i, r := range rows {
		out[i] = relayRange{prefix: netip.MustParsePrefix(r.p), word: r.word}
	}
	return out
}

// relayAddress judges an address the relay is about to connect to: it
// returns "" for a public address that is none of own (red's own
// addresses), and otherwise the word for why not. An IPv4-mapped IPv6
// address is refused as such, whatever IPv4 address it holds. It is a pure
// function.
func relayAddress(a netip.Addr, own []netip.Addr) string {
	if !a.IsValid() {
		return "address"
	}
	a = a.WithZone("")
	if a.Is4In6() {
		return "mapped"
	}
	for _, o := range own {
		if o.WithZone("").Unmap() == a {
			return "own"
		}
	}
	for _, r := range relayRanges() {
		if r.prefix.Contains(a) {
			return r.word
		}
	}
	if a.Is6() && !netip.MustParsePrefix("2000::/3").Contains(a) {
		return "reserved"
	}
	return ""
}

// relayOwn returns red's own addresses: every address of its interfaces,
// local, the address the machine reached red on, and dnsAddr's address when
// it is one ("host:port", Config.DNSAddr: the host's public address, which
// behind a one-to-one NAT is on no interface, and is where tunnel.<zone>
// leads).
func relayOwn(local net.Addr, dnsAddr string) []netip.Addr {
	var own []netip.Addr
	if ap, err := netip.ParseAddrPort(dnsAddr); err == nil && !ap.Addr().IsUnspecified() {
		own = append(own, ap.Addr().WithZone("").Unmap())
	}
	if ta, ok := local.(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			own = append(own, a.Unmap())
		}
	}
	addrs, _ := net.InterfaceAddrs()
	for _, ad := range addrs {
		if n, ok := ad.(*net.IPNet); ok {
			if a, ok := netip.AddrFromSlice(n.IP); ok {
				own = append(own, a.Unmap())
			}
		}
	}
	return own
}

// errRelayRefused is what the dialer's Control returns for an address the
// rule refuses.
var errRelayRefused = errors.New("red: the relay refuses this address")

// relayDial resolves host with red's own resolver and connects to it on
// run.port, judging in Control the address actually being connected to,
// so that a name that resolves to an address the rule refuses is never
// reached, whatever it resolved to a moment before. It returns the
// connection, or nil and the word logged for why not.
func relayDial(ctx context.Context, host string, run relayRun, own []netip.Addr) (net.Conn, string) {
	var mu sync.Mutex
	why := "connect"
	d := net.Dialer{
		Timeout:  relayDialTimeout,
		Resolver: &net.Resolver{},
		Control: func(_, address string, _ syscall.RawConn) error {
			word := ""
			ap, err := netip.ParseAddrPort(address)
			switch {
			case err != nil:
				word = "address"
			case ap.Port() != run.port:
				word = "port"
			case run.admit != nil && run.admit(ap.Addr()):
			default:
				word = relayAddress(ap.Addr(), own)
			}
			if word != "" {
				mu.Lock()
				why = word
				mu.Unlock()
				return errRelayRefused
			}
			return nil
		},
	}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(run.port))))
	if err != nil {
		var dnsErr *net.DNSError
		mu.Lock()
		defer mu.Unlock()
		if errors.As(err, &dnsErr) {
			return nil, "resolve"
		}
		return nil, why
	}
	return c, ""
}

// relayBook counts the relays: open now, by machine and in all, and the
// pace of new relays of each machine. Its caller holds state.mu.
type relayBook struct {
	open  map[signed.PublicKey]int
	total int
	pace  *tunnelPace // new relays of each machine
	seen  *relaySeen  // the credentials' nonces taken
	live  map[*relayLive]struct{}
	log   logGate
}

func newRelayBook() relayBook {
	return relayBook{
		open: make(map[signed.PublicKey]int),
		pace: newTunnelPace(relayBurst, relayEvery),
		seen: newRelaySeen(relaySeenPerMachine, relaySeenMax),
		live: make(map[*relayLive]struct{}),
	}
}

// admit takes a new relay of key at now, measured time, and returns "", or
// the word logged for the limit that refuses it. The open counts are
// checked before the pace, so that a relay refused for them spends nothing
// of the hour's.
func (b *relayBook) admit(key signed.PublicKey, now time.Duration) string {
	switch {
	case b.open[key] >= relayMaxOpenPerMachine:
		return "open-machine"
	case b.total >= relayMaxOpen:
		return "open"
	case !b.pace.allow(key, now):
		return "pace"
	}
	b.open[key]++
	b.total++
	return ""
}

// done gives back a relay's places.
func (b *relayBook) done(key signed.PublicKey) {
	dec(b.open, key)
	b.total--
}

// keep forgets the pace of each key for which in returns false. The nonces
// taken are kept until they lapse, whatever the file: a machine that leaves
// it and comes back must not find its old credentials good again.
func (b *relayBook) keep(in func(signed.PublicKey) bool, now time.Duration) {
	b.pace.keep(in, now)
}

// relayLive is one relay taken: its machine, host and the machine's name,
// and how to cut it. Its fields after name are guarded by state.mu.
type relayLive struct {
	key  signed.PublicKey
	host string
	name string
	// cut closes both connections, once they exist; gone says the relay must
	// not go on (its machine or host left the file, or it ended).
	cut  func()
	gone bool
}

// relayAdmit runs the checks of a parsed request against the file in force
// and the clock, cheapest first, then the one signature check, then the
// limits. It returns the relay taken, or the refusal word and the word to
// log.
//
// The cost of a flood: one Ed25519 check, some 50 µs of one core, for a
// request that names a machine in the file, a host its grant lists and a
// minute within five of red's, and none for any other. Each request takes
// a new port-80 connection (keep-alives are off), and port 80 holds at most
// 200 at once, 10 from one source (defaultRedirectMaxConns,
// defaultRedirectMaxPerSource), so the checks are bounded by how fast those
// connections are opened and parsed, the work port 80 already does: at
// 20,000 such requests a second, one core.
func (s *state) relayAdmit(ask relayAsk) (*relayLive, string, string) {
	now := s.cfg.Clock.Now()
	el := s.cfg.Clock.Elapsed()
	s.mu.Lock()
	pg := s.relayGrant(ask.key)
	switch {
	case s.file == nil:
		s.mu.Unlock()
		return nil, relayRefuseOff, relayRefuseOff
	case pg == nil:
		s.mu.Unlock()
		return nil, relayRefuseMachine, relayRefuseMachine
	case !slices.Contains(pg.grant.Authorities, ask.host):
		s.mu.Unlock()
		return nil, relayRefuseHost, relayRefuseHost
	}
	s.mu.Unlock()

	if !relayInWindow(ask.minute, unixMinute(now)) {
		return nil, relayRefuseMinute, relayRefuseMinute
	}
	if !relayVerify(ask) {
		return nil, relayRefuseSignature, relayRefuseSignature
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// The file may have changed while the signature was checked.
	pg = s.relayGrant(ask.key)
	switch {
	case pg == nil:
		return nil, relayRefuseMachine, relayRefuseMachine
	case !slices.Contains(pg.grant.Authorities, ask.host):
		return nil, relayRefuseHost, relayRefuseHost
	}
	// The nonce is taken before the limits, so that a credential they
	// refuse cannot be used later either.
	switch s.relays.seen.take(ask.key, ask.nonce, ask.minute, unixMinute(now), el) {
	case seenReplay:
		return nil, relayRefuseReplay, relayRefuseReplay
	case seenFull:
		return nil, relayRefuseLimit, "seen-full"
	}
	if word := s.relays.admit(ask.key, el); word != "" {
		return nil, relayRefuseLimit, word
	}
	lv := &relayLive{key: ask.key, host: ask.host, name: pg.grant.Portal}
	s.relays.live[lv] = struct{}{}
	return lv, "", ""
}

// relayGrant is the grant in force of the machine with key, or nil. The
// caller holds mu.
func (s *state) relayGrant(key signed.PublicKey) *portalGrant {
	if s.file == nil {
		return nil
	}
	return s.file.grants[key]
}

// relayAttach gives lv its cut, and reports false if lv may not go on.
func (s *state) relayAttach(lv *relayLive, cut func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lv.gone {
		return false
	}
	lv.cut = cut
	return true
}

// relayDone gives back lv's places.
func (s *state) relayDone(lv *relayLive) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lv.gone = true
	lv.cut = nil
	delete(s.relays.live, lv)
	s.relays.done(lv.key)
}

// relayCuts marks gone every relay the file nf no longer allows (its
// machine is not in it, or its grant no longer lists the host), and returns
// the cuts of those already connected. The caller holds mu.
func (s *state) relayCuts(nf *file) []func() {
	var cuts []func()
	for lv := range s.relays.live {
		pg := nf.grants[lv.key]
		if pg != nil && slices.Contains(pg.grant.Authorities, lv.host) {
			continue
		}
		lv.gone = true
		if lv.cut != nil {
			cuts = append(cuts, lv.cut)
		}
	}
	return cuts
}

// relayRefused logs a refusal at most once every relayLogEvery in all, with
// the count of those not logged since the last line.
func (s *state) relayRefused(word string) {
	s.mu.Lock()
	due, unlogged := s.relays.log.dueEvery(s.cfg.Clock.Elapsed(), relayLogEvery)
	s.mu.Unlock()
	if due {
		s.log.Info("port 80: relay refused", "reason", word, "not_logged", unlogged)
	}
}

// refuseRelay sends the answer to a relay request refused for the reason
// word: relayAnswerWord's word, never word itself.
func refuseRelay(w http.ResponseWriter, word string) {
	word = relayAnswerWord(word)
	hd := w.Header()
	hd["Date"] = nil
	hd.Set("Connection", "close")
	hd.Set("Content-Type", "text/plain; charset=utf-8")
	status := relayStatus(word)
	if status == http.StatusProxyAuthRequired {
		hd.Set("Proxy-Authenticate", `Basic realm="portalgun-relay"`)
	}
	hd.Set("Content-Length", strconv.Itoa(len(word)+1))
	w.WriteHeader(status)
	_, _ = io.WriteString(w, word+"\n")
}

// connect handles a CONNECT request on port 80 (D-12).
func (h *redirectHandler) connect(w http.ResponseWriter, r *http.Request) {
	if h.relay == nil {
		h.refusedOff()
		refuseRelay(w, relayRefuseOff)
		return
	}
	s := h.relay.impl
	run := relayRunOf(s.cfg.RelayTest).forTarget(r.RequestURI)
	ask, word := parseRelayAsk(r.RequestURI, r.Header.Values("Proxy-Authorization"), run.port)
	if word != "" {
		s.relayRefused(word)
		refuseRelay(w, word)
		return
	}
	lv, word, logWord := s.relayAdmit(ask)
	if lv == nil {
		s.relayRefused(logWord)
		refuseRelay(w, word)
		return
	}
	defer s.relayDone(lv)

	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	up, why := relayDial(r.Context(), ask.host, run, relayOwn(local, s.cfg.DNSAddr))
	if up == nil {
		s.relayRefused("dial-" + why)
		refuseRelay(w, relayRefuseDial)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		refuseRelay(w, relayRefuseDial)
		return
	}
	down, brw, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		refuseRelay(w, relayRefuseDial)
		return
	}
	var once sync.Once
	cut := func() {
		once.Do(func() {
			_ = down.Close()
			_ = up.Close()
		})
	}
	defer cut()
	if !s.relayAttach(lv, cut) {
		return
	}
	stop := context.AfterFunc(h.ctx, cut)
	defer stop()
	if rc, ok := down.(*redirectConn); ok {
		rc.lift()
	}
	var early []byte
	if n := brw.Reader.Buffered(); n > 0 {
		early, _ = brw.Reader.Peek(n)
		early = bytes.Clone(early)
	}
	// A connection's deadlines are measured on the system's clock, so its
	// wall time is the one given; red's Clock may be a test's.
	end := pipeRelay(down, up, early, run, cut, time.Now)
	h.relayEnded(s, lv, end)
}

// relayEnded logs a relay's end: a line per relay, which the pace of new
// relays bounds.
func (h *redirectHandler) relayEnded(s *state, lv *relayLive, end relayEnd) {
	s.log.Info("port 80: relay ended", "portal", lv.name, "host", lv.host, "end", end.why, "up", end.up, "down", end.down)
}

// relayEnd is how a relay ended and how many bytes went each way.
type relayEnd struct {
	why      string
	up, down int64
}

// pipeRelay answers 200 on down, then copies down to up (early first) and
// up to down until either ends or a limit of run is passed, and cuts both.
// It never reads what it copies. now is its caller's clock, the one the
// connections' deadlines are set by.
func pipeRelay(down, up net.Conn, early []byte, run relayRun, cut func(), now func() time.Time) relayEnd {
	start := now()
	end := start.Add(run.life)
	touch := func() {
		d := now().Add(run.idle)
		if d.After(end) {
			d = end
		}
		_ = down.SetDeadline(d)
		_ = up.SetDeadline(d)
	}
	touch()
	if _, err := io.WriteString(down, relayAnswer); err != nil {
		cut()
		return relayEnd{why: "closed"}
	}
	var (
		mu   sync.Mutex
		why  string
		done = make(chan struct{})
		ups  int64
	)
	finish := func(w string) {
		mu.Lock()
		if why == "" {
			why = w
		}
		mu.Unlock()
		cut()
	}
	go func() {
		defer close(done)
		n, w := copyRelay(up, down, early, run, end, touch, now)
		mu.Lock()
		ups = n
		mu.Unlock()
		finish(w)
	}()
	n, w := copyRelay(down, up, nil, run, end, touch, now)
	finish(w)
	<-done
	mu.Lock()
	defer mu.Unlock()
	return relayEnd{why: why, up: ups, down: n}
}

// copyRelay copies src to dst, after early, until src ends, an operation
// fails or passes its deadline, or more than run.maxBytes have gone. It
// returns how many bytes went and the word for why it stopped.
func copyRelay(dst, src net.Conn, early []byte, run relayRun, end time.Time, touch func(), now func() time.Time) (int64, string) {
	var n int64
	if len(early) > 0 {
		if int64(len(early)) > run.maxBytes {
			return 0, "bytes"
		}
		if _, err := dst.Write(early); err != nil {
			return 0, endWord(err, now(), end)
		}
		n = int64(len(early))
	}
	buf := make([]byte, relayBuffer)
	for {
		m, err := src.Read(buf)
		if m > 0 {
			if n+int64(m) > run.maxBytes {
				return n, "bytes"
			}
			touch()
			if _, werr := dst.Write(buf[:m]); werr != nil {
				return n, endWord(werr, now(), end)
			}
			n += int64(m)
		}
		if err != nil {
			return n, endWord(err, now(), end)
		}
	}
}

// endWord names why a relay's copy stopped on err at now, the relay's life
// ending at end. It is a pure function.
func endWord(err error, now, end time.Time) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		if !now.Before(end) {
			return "life"
		}
		return "idle"
	}
	return "closed"
}
