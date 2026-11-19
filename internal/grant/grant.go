// Package grant defines what the admin signs and what a blue reports
// (SPEC §10): the grant, the tunnel statement, the report, and the file
// pushed to red. It reads and writes their payloads and checks their form.
//
// This package checks form only: that a payload is spelled the one accepted
// way and that every field obeys the rules for its kind. Whether a grant is
// fresh, in order and meant for this machine is decided elsewhere (SPEC §4),
// with a clock.
//
// One spelling. A payload is accepted only if it is byte for byte what
// Marshal would write for the same content. That one check refuses unknown
// fields, repeated fields, other spellings of a number or a string, spare
// space and fields in another order. Lists that have a natural order must be
// in it, so the same content never has two payloads.
//
// Payloads come from other machines and may be hostile. Every Parse function
// has a size limit, never panics, and returns errors that contain no part of
// the input: each is one of the package's error values, or ErrInvalid wrapped
// with a fixed text that names the rule broken.
package grant

import (
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

const (
	// Format is the one format of every payload of this package: grant,
	// tunnel statement, pushed file and report are written in it and read
	// in it alone (SPEC §6; "Proposed for phase P", the formats of stage
	// (ii): a new number, so that what an older build wrote is refused
	// unread). A payload in any other format is ErrFormat.
	Format = 5

	// Size limits on payloads, in bytes (SPEC §10, §11).
	MaxGrant     = 512_000
	MaxStatement = 4_000
	MaxReport    = 256_000
	MaxPushed    = 16_000_000
)

// The reasons a payload is refused.
var (
	// ErrSize: the payload is longer than the limit for its kind.
	ErrSize = errors.New("grant: larger than the limit for its kind")
	// ErrSpelling: the payload is not valid JSON for its kind, or is not byte
	// for byte what Marshal would write for the same content.
	ErrSpelling = errors.New("grant: not in the one accepted spelling")
	// ErrFormat: the payload's format is not one this program reads.
	ErrFormat = errors.New("grant: format not supported")
	// ErrInvalid: a field breaks a rule. Always wrapped with a fixed text
	// naming the rule, as in fmt.Errorf("%w: %s", ErrInvalid, rule).
	ErrInvalid = errors.New("grant: invalid")
)

// Access says who may reach a portal (SPEC §6, "Proposed for phase O",
// O-9): everyone, or only the holders of the keys and links the entry lists.
type Access string

// The two accesses a grant may carry. They are the wire values.
const (
	// AccessOpen: blue forwards every request; no key or link is listed.
	AccessOpen Access = "open"
	// AccessRestricted: blue forwards a request only with a key or a link's
	// session that the entry lists. With an empty list it serves no one.
	AccessRestricted Access = "restricted"
)

// Known reports whether a is one of the two accesses.
func (a Access) Known() bool { return a == AccessOpen || a == AccessRestricted }

// Restricted reports whether nothing reaches a portal of access a without a
// credential that blue checks.
func (a Access) Restricted() bool { return a == AccessRestricted }

// EntryKind says what an entry of a grant is.
type EntryKind string

// The kinds of entry.
const (
	// KindStatic is a name of its own: one label directly under the zone.
	KindStatic EntryKind = "static"
	// KindFixed is a name set by the admin under the machine's wildcard.
	KindFixed EntryKind = "fixed"
	// KindWildcard is a wildcard portal ("Proposed for phase P", P-C4): its
	// Name is "<label>.<zone>", one label under the zone, and it serves every
	// name exactly one label under that name (Lookup), never the name itself
	// and never a deeper one. It is open, and has no route, no unlisted mark,
	// no keys and no links.
	KindWildcard EntryKind = "wildcard"
)

// MaxNames is the most static, fixed and wildcard entries a grant may hold
// (N-4; a wildcard portal counts as one, "Proposed for phase P", P-C4).
// With the caps on credentials it keeps every valid grant within MaxGrant
// (O-11): the largest, MaxNames unlisted entries, MaxKeys keys (138 bytes
// each at their largest) and MaxLinks links with every name, path, number
// and payload at its largest, and MaxAuthorities authorities of 253 bytes,
// is 456,873 bytes, and a test holds it to at most 480,000
// (TestWorstCredentialGrantFits). A wildcard portal, with no credential and
// no route, is smaller than an unlisted entry. The largest valid report
// about such a grant is 69,492 bytes, within nine
// tenths of MaxReport (TestWorstReportFitsAtMaxNames). MaxServed is
// MaxNames, so that every name is served.
const MaxNames = 40

// Entry is one entry of a grant: a static or a fixed name (SPEC §6,
// "Proposed for phase N", N-4), or a wildcard portal ("Proposed for phase
// P", P-C4). Its fields are in their one order; those marked omitted are
// left out when empty.
type Entry struct {
	Kind   EntryKind `json:"kind"`
	Name   string    `json:"name"`             // the full name
	Access Access    `json:"access"`           // open or restricted
	Port   int       `json:"port,omitempty"`   // the service's port on 127.0.0.1; set instead of Socket
	Socket string    `json:"socket,omitempty"` // the socket's absolute path (ValidSocketPath); set instead of Port
	// Issuer is, on a wildcard entry only, the address (a URI) of the ACME
	// account its certificate is issued under, as the grant's
	// WildcardIssuer; empty means the machine's own, first account
	// ("Proposed for phase P", P-C4, P-C9).
	Issuer   string `json:"issuer,omitempty"`
	Route    *Route `json:"route,omitempty"`    // optional on any entry (O-10)
	Unlisted bool   `json:"unlisted,omitempty"` // fixed entries only: the name is unlisted, 26 random characters
	// Keys and Links are the keys and links of a restricted entry, each
	// ascending by ID; omitted for none, and always on an open entry.
	Keys  []Key  `json:"keys,omitempty"`
	Links []Link `json:"links,omitempty"`
}

// The limits of the credentials a grant lists (SPEC §6, "Proposed for phase
// O", O-11): a key or a link is a credential. Keys and links are counted
// apart, never pooled.
const (
	// MaxKeys is the most keys a grant lists, with no smaller number for one
	// entry.
	MaxKeys = 2000
	// MaxLinks is the most links a grant lists, and MaxLinksPerPortal the
	// most one entry lists.
	MaxLinks          = 300
	MaxLinksPerPortal = 16
	// MaxPayload is the most bytes of a link's payload (ValidPayload).
	MaxPayload = 128
	// CredentialWindow is the longest time, in seconds, after a grant's
	// signing that its credentials may be used: seven days. A grant's
	// CredentialsUntil, and a link's Expires, are at most this after Signed.
	CredentialWindow = 7 * 24 * 3600
	// MaxLinkUses is the most confirmations a link allows.
	MaxLinkUses = 10
	// MaxLinkSession is the longest life of a link's session, in seconds.
	MaxLinkSession = 7 * 24 * 3600
)

// Key is a key as a grant lists it: a program's way in to the restricted
// portal of its entry, sent as a bearer token (SPEC §6, "Proposed for phase
// O"). The grant holds the key's hash, never the key, and no payload (O-14).
type Key struct {
	ID      string `json:"id"`                // 16 random bytes as 32 lower-case hex digits
	Hash    string `json:"hash"`              // the tagged hash of the key (key.Hash.Text), base64url of 32 bytes
	Expires int64  `json:"expires,omitempty"` // seconds since 1970; 0 for none
	// Minted is true for a key portalgun made (key generate), and left out for a
	// key the application made (key add): blue removes the Authorization
	// header for the first and passes it to the service for the second (O-6).
	Minted bool `json:"minted,omitempty"`
}

// Link is a magic link as a grant lists it (SPEC §6, "Proposed for phase
// N"). The grant holds the hash of the link's token, never the token.
type Link struct {
	ID      string `json:"id"`                // as a key's
	Hash    string `json:"hash"`              // the tagged hash of the token (link.Hash.Text), base64url of 32 bytes
	Since   int64  `json:"since"`             // the serial of the grant that first listed it, at most this grant's
	Expires int64  `json:"expires"`           // seconds since 1970; at most Signed + CredentialWindow
	Uses    int    `json:"uses"`              // how many confirmations it allows, 1 to MaxLinkUses
	Session int64  `json:"session"`           // the life of each of its sessions, seconds, 1 to MaxLinkSession
	Idle    int64  `json:"idle"`              // how long a session may go unused, seconds, 1 to Session
	Payload string `json:"payload,omitempty"` // ValidPayload; told to the service with every request of its sessions
}

// CredentialsUntil is the CredentialsUntil an admin writes in a grant signed
// at signed that expires at expires: the earlier of expires and signed plus
// CredentialWindow.
func CredentialsUntil(signed, expires int64) int64 {
	return min(signed+CredentialWindow, expires)
}

// ValidPayload reports whether p may be a link's payload: at most
// MaxPayload bytes, each from 0x20 to 0x7E, neither beginning nor ending with
// a space.
func ValidPayload(p string) bool {
	return len(p) <= MaxPayload && printable(p) && !strings.HasPrefix(p, " ") && !strings.HasSuffix(p, " ")
}

// MaxAuthorities is the most hosts a grant's Authorities lists: one for
// each of the machine's two accounts ("Proposed for phase P", D-12.4).
const MaxAuthorities = 2

// Limits of a portal's route, and of a key's life.
const (
	// MaxRoutePath is the most bytes a route's path may have.
	MaxRoutePath = 256
	// MaxRouteBody is the largest body a route may allow, in bytes.
	MaxRouteBody = 16 << 20
	// MaxKeyTTL is the longest life the admin may give a key, in seconds:
	// ten years. A grant does not carry it.
	MaxKeyTTL = 10 * 365 * 24 * 3600
)

// Route is the one route of a portal that has one (O-10): one path,
// compared whole, with the methods allowed and the largest body.
type Route struct {
	Path    string   `json:"path"`     // one path, compared whole; see PlainPath
	Methods []string `json:"methods"`  // ascending, no repeats, not empty
	MaxBody int64    `json:"max_body"` // 0 to MaxRouteBody
}

// Grant is the payload of a grant: what one blue may serve.
type Grant struct {
	Format    int    `json:"format"`
	Portal    string `json:"portal"`     // the machine's name, one label
	PortalKey string `json:"portal_key"` // its Ed25519 key, as signed.PublicKey.String
	Tunnel    string `json:"tunnel"`     // red's tunnel address, "tunnel.<zone>"
	Serial    int64  `json:"serial"`
	Signed    int64  `json:"signed"`  // seconds since 1970
	Expires   int64  `json:"expires"` // seconds since 1970
	// CredentialsUntil is when the keys and links the grant lists, and the
	// sessions of its links, stop being usable, by blue's time: after
	// Signed, at most Expires and at most CredentialWindow after Signed
	// (SPEC §6, "Proposed for phase N", N-3). Every grant has one.
	CredentialsUntil int64 `json:"credentials_until"`
	// Wildcard is the label of the machine's wildcard, "*.<label>.<zone>", or
	// empty if it has none.
	Wildcard string `json:"wildcard,omitempty"`
	// WildcardIssuer is the address (a URI) of the ACME account under which
	// the machine's wildcard certificate is issued; empty means the machine's
	// own, first account. Present only if Wildcard is, and then the wildcard
	// holds unlisted names only.
	WildcardIssuer string `json:"wildcard_issuer,omitempty"`
	// Authorities are the hosts of the ACME authorities the gateway may
	// relay this machine to ("Proposed for phase P", D-12.4): at most
	// MaxAuthorities, each a name in canonical form (lower case, no port, no
	// trailing dot), strictly ascending; omitted for none.
	Authorities []string `json:"authorities,omitempty"`
	// Entries is never nil in a valid Grant; a machine with no names has an
	// empty list, written as [].
	Entries []Entry `json:"entries"`
}

// Validate checks every field of g against the rules below, and returns nil
// or ErrFormat or a wrapped ErrInvalid.
//
//   - Format is Format, else ErrFormat.
//   - Portal is one label (names.ValidLabel). PortalKey is an Ed25519 public
//     key in its accepted form.
//   - Tunnel is a name whose first label is "tunnel" and which has at least
//     one more label. The rest of it is the zone.
//   - Serial and Signed are at least 1, and Expires is after Signed.
//   - CredentialsUntil is after Signed, at most Expires and at most
//     CredentialWindow after Signed.
//   - Wildcard, if set, is one label and is not reserved (names.Reserved).
//   - WildcardIssuer, if set, needs a Wildcard, is an account address as
//     pairing.ValidAccount takes it, and makes the wildcard hold unlisted
//     names only: every fixed entry has Unlisted true.
//   - Authorities at most MaxAuthorities, each a name in canonical form,
//     strictly ascending.
//   - Entries is not nil, at most MaxNames, static, fixed and wildcard
//     entries only, in ascending order of Name, no name twice; a wildcard
//     entry's name is no static entry's.
//   - A static entry's Name is exactly one label under the zone; that label
//     is not reserved and is not the Wildcard label.
//   - A fixed entry needs a Wildcard, and its Name is exactly one label under
//     "<wildcard>.<zone>".
//   - A wildcard entry's Name is exactly one label under the zone; that
//     label is not reserved and is not the Wildcard label. It has no Route,
//     is not Unlisted, lists no Keys and no Links, and is open. Its Issuer,
//     if set, is an account address as pairing.ValidAccount takes it; no
//     other entry has an Issuer.
//   - Each entry has a known Access (open or restricted); exactly one of
//     Port (1 to 65535) and Socket (ValidSocketPath); a Route or none, as
//     CheckRoute takes it, whatever its Access; Unlisted true only on a
//     fixed entry whose own label is names.UnlistedNameLen characters of the
//     random alphabet, and whose Access is restricted.
//   - An entry lists Keys and Links only when it is restricted, Links at
//     most MaxLinksPerPortal, each list ascending by ID; the grant lists at
//     most MaxKeys keys and, apart, at most MaxLinks links. No ID and no
//     Hash appears twice in the grant. A key's ID is 32 lower-case hex
//     digits, its Hash base64url of exactly 32 bytes, its Expires 0 or at
//     least 1. A link's ID and Hash are as a key's; its Since is from 1 to
//     Serial, its Expires from 1 to Signed plus CredentialWindow, its Uses
//     from 1 to MaxLinkUses, its Session from 1 to MaxLinkSession, its
//     Idle from 1 to Session and its Payload ValidPayload.
func (g *Grant) Validate() error {
	return g.validate()
}

// Zone returns the zone of a valid grant: Tunnel without its first label. It
// returns the zero Name if Tunnel is not valid.
func (g *Grant) Zone() names.Name {
	if g == nil {
		return names.Name{}
	}
	z, _ := tunnelZone(g.Tunnel)
	return z
}

// Marshal validates g and returns its payload in the one accepted spelling.
// It returns ErrSize if the payload would exceed MaxGrant.
func (g *Grant) Marshal() ([]byte, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	return canonicalLimited(g, MaxGrant)
}

// ParseGrant reads a grant's payload. In order: ErrSize if it is longer than
// MaxGrant; ErrSpelling if it is not JSON for a Grant with no unknown field;
// the result of Validate; ErrSpelling if it is not byte for byte what Marshal
// writes for the same content.
func ParseGrant(payload []byte) (*Grant, error) {
	g := new(Grant)
	if err := parseInto(payload, MaxGrant, g, g.Validate); err != nil {
		return nil, err
	}
	return g, nil
}

// Hash returns the hash by which a grant or a statement is known: the SHA-256
// of its payload, as base64url without padding.
func Hash(payload []byte) string {
	sum := sha256.Sum256(payload)
	return signed.EncodeText(sum[:])
}
