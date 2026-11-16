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

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

const (
	// Format is the format this program writes when a payload needs nothing
	// newer: every tunnel statement, pushed file and report, and every grant
	// that uses no field of format 2 (Grant.LowestFormat). A writer that needs
	// NewestFormat says so itself (Grant.MarshalAs).
	Format = 1
	// NewestFormat is the newest format this program reads. Format 2 adds an
	// account and a request id of their own to an unlisted entry, lets a
	// wildcard with an issuer of its own go without an account, and adds
	// sockets, routes, key modes and unlisted portals to a report's requests.
	NewestFormat = 2
	// OldestFormat is the oldest format this program reads. A program reads
	// the newest format and the one before it; there is no format before 1.
	OldestFormat = 1

	// Size limits on payloads, in bytes (SPEC §10, §11).
	MaxGrant     = 256_000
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

// Mode is an access mode.
type Mode string

// The access modes a grant may carry.
const (
	ModeOpen Mode = "open"
	ModeLink Mode = "link"
	// ModeKey is a protected name that programs reach with a key in the
	// path (SPEC §6, "Protected names, keys and sockets").
	ModeKey Mode = "key"
	// ModeLinkKey is a protected name with both ways in. It has this one
	// spelling.
	ModeLinkKey Mode = "link,key"
)

// Known reports whether m is one of the four modes.
func (m Mode) Known() bool {
	return m == ModeOpen || m == ModeLink || m == ModeKey || m == ModeLinkKey
}

// HasLink reports whether a link is a way in to a name of mode m. Code that
// asks "is this a link name" asks this, never m == ModeLink.
func (m Mode) HasLink() bool { return m == ModeLink || m == ModeLinkKey }

// HasKey reports whether a key is a way in to a name of mode m.
func (m Mode) HasKey() bool { return m == ModeKey || m == ModeLinkKey }

// Protected reports whether nothing reaches a name of mode m without a
// credential that blue checks: every known mode but open.
func (m Mode) Protected() bool { return m.HasLink() || m.HasKey() }

// EntryKind says what an entry of a grant is.
type EntryKind string

// The kinds of entry.
const (
	// KindStatic is a name of its own: one label directly under the zone.
	KindStatic EntryKind = "static"
	// KindFixed is a name set by the admin under the machine's wildcard.
	KindFixed EntryKind = "fixed"
	// KindRandom is the machine's list of random names under its wildcard,
	// with the block of ports they may be mapped to.
	KindRandom EntryKind = "random"
)

// Limits of a wildcard's random names (SPEC §8).
const (
	// MaxRandomNames is the most random names a wildcard may have.
	MaxRandomNames = 256
	// MinBlockPort and MaxBlockPort bound a port block.
	MinBlockPort = 1024
	MaxBlockPort = 65535
	// MaxPortBlock is the most ports a block may hold.
	MaxPortBlock = 1024
)

// MaxNames is the most static and fixed entries a grant may hold. The wildcard's
// random names are not counted: they are bounded by MaxRandomNames. The cap
// exists so that the report blue signs about such a grant always fits in
// MaxReport: the largest valid report for a grant of MaxNames such entries
// and 256 random names, every name as long as a name may be and every field
// as large as it may be, is at most nine tenths of MaxReport. It is less than
// MaxServed less MaxRandomNames, so that every name is served.
const MaxNames = 40

// Account is a local account on the private machine: its name and its number.
type Account struct {
	Name string `json:"name"`
	UID  uint32 `json:"uid"`
}

// Entry is one entry of a grant. Which fields are set depends on Kind; a
// field that does not belong to the kind must be empty or zero.
type Entry struct {
	Kind EntryKind `json:"kind"`

	// Static and fixed entries.
	Name       string   `json:"name,omitempty"`       // the full name
	Mode       Mode     `json:"mode,omitempty"`       // open, link, key or link,key
	Port       int      `json:"port,omitempty"`       // the service's port on 127.0.0.1; set instead of Socket
	Account    *Account `json:"account,omitempty"`    // the owner, if the name has one
	Generation uint64   `json:"generation,omitempty"` // Mode.HasLink: at least 1; otherwise 0

	Socket        string `json:"socket,omitempty"`         // the socket's name: one label; set instead of Port
	KeyGeneration uint64 `json:"key_generation,omitempty"` // at least 1 exactly when Mode.HasKey()
	Route         *Route `json:"route,omitempty"`          // present exactly when Mode.HasKey()
	KeyMaxTTL     int64  `json:"key_max_ttl,omitempty"`    // seconds; 0 = none; only when Mode.HasKey()
	Door          bool   `json:"door,omitempty"`           // fixed entries only: the name is a door
	// Request is the id of the report's request this entry was approved
	// from: format 2, unlisted entries only, never the same twice in a grant.
	Request string `json:"request,omitempty"`

	// The random entry.
	Names     []string `json:"names,omitempty"`      // full names, ascending, no repeats
	FirstPort int      `json:"first_port,omitempty"` // the port block, both ends included
	LastPort  int      `json:"last_port,omitempty"`
}

// Limits of a key name's route and keys.
const (
	// MaxRoutePath is the most bytes a route's path may have.
	MaxRoutePath = 256
	// MaxRouteBody is the largest body a route may allow, in bytes.
	MaxRouteBody = 16 << 20
	// MaxKeyTTL is the longest life a name may set for a key, in seconds:
	// ten years.
	MaxKeyTTL = 10 * 365 * 24 * 3600
)

// Route is the one route of a key name: one path, compared whole, with the
// methods allowed and the largest body.
type Route struct {
	Path    string   `json:"path"`     // one path, compared whole; see PlainPath
	Methods []string `json:"methods"`  // ascending, no repeats, not empty
	MaxBody int64    `json:"max_body"` // 0 to MaxRouteBody
}

// Grant is the payload of a grant: what one blue may serve.
type Grant struct {
	Format       int    `json:"format"`
	OldestFormat int    `json:"oldest_format"` // the oldest format this machine may accept
	Portal       string `json:"portal"`        // the machine's name, one label
	PortalKey    string `json:"portal_key"`    // its Ed25519 key, as signed.PublicKey.String
	Tunnel       string `json:"tunnel"`        // red's tunnel address, "tunnel.<zone>"
	Serial       int64  `json:"serial"`
	Signed       int64  `json:"signed"`  // seconds since 1970
	Expires      int64  `json:"expires"` // seconds since 1970
	// Wildcard is the label of the machine's wildcard, "*.<label>.<zone>", or
	// empty if it has none.
	Wildcard string `json:"wildcard,omitempty"`
	// WildcardAccount is the wildcard's one account, by name and number: it
	// owns every name under the wildcard that has no account of its own.
	// Present only if Wildcard is. In format 1 it is always present with a
	// Wildcard; in format 2 it may be absent when WildcardIssuer is set.
	WildcardAccount *Account `json:"wildcard_account,omitempty"`
	// WildcardIssuer is the address (a URI) of the ACME account under which
	// the machine's wildcard certificate is issued; empty means the machine's
	// own, first account. Present only if Wildcard is, and then the wildcard
	// holds door names only.
	WildcardIssuer string `json:"wildcard_issuer,omitempty"`
	// Entries is never nil in a valid Grant; a machine with no names has an
	// empty list, written as [].
	Entries []Entry `json:"entries"`
}

// Validate checks every field of g against the rules below, and returns nil
// or ErrFormat or a wrapped ErrInvalid.
//
//   - Format is between OldestFormat and NewestFormat (the constants), else
//     ErrFormat. The field OldestFormat is at least 1 and at most the field
//     Format.
//   - Machine is one label (names.ValidLabel). PortalKey is an Ed25519 public
//     key in its accepted form.
//   - Tunnel is a name whose first label is "tunnel" and which has at least
//     one more label. The rest of it is the zone.
//   - Serial and Signed are at least 1, and Expires is after Signed.
//   - Wildcard, if set, is one label, is not reserved (names.Reserved), and
//     comes with a WildcardAccount, valid as an entry's Account is; in
//     format 2 the WildcardAccount may be absent when WildcardIssuer is set.
//     Without a Wildcard there is no WildcardAccount.
//   - WildcardIssuer, if set, needs a Wildcard, is an account address as
//     pairing.ValidAccount takes it, and makes the wildcard hold door
//     names only: no random entry, and every fixed entry has Door true.
//   - Entries is not nil. Static and fixed entries come first, in ascending
//     order of Name; at most one random entry comes last.
//   - A static entry's Name is exactly one label under the zone; that label
//     is not reserved and is not the Wildcard label.
//   - A fixed entry needs a Wildcard, and its Name is exactly one label under
//     "<wildcard>.<zone>".
//   - A static or fixed entry has a known Mode (open, link, key or
//     link,key); exactly one of Port (1 to 65535) and Socket (ValidSocketName);
//     Generation at least 1 exactly when Mode.HasLink and KeyGeneration at
//     least 1 exactly when Mode.HasKey; a Route exactly when Mode.HasKey,
//     whose Path is PlainPath, whose Methods are from DELETE, GET, HEAD,
//     OPTIONS, PATCH, POST, PUT in ascending order, none twice, at least
//     one, and whose MaxBody is from 0 to MaxRouteBody; KeyMaxTTL 0 unless
//     Mode.HasKey and then from 0 to MaxKeyTTL; Door true only on a fixed
//     entry whose own label is names.DoorNameLen characters of the random
//     alphabet; and an Account, if present, whose Name matches
//     ^[a-z_][a-z0-9_-]{0,31}$ and whose UID is neither 0 nor 65534. Its
//     Names, FirstPort and LastPort are empty.
//   - In format 1 a fixed entry never has an Account (it belongs to the
//     wildcard's account) and no entry has a Request.
//   - In format 2 a fixed entry with Door true has an Account and a Mode
//     other than open, and a fixed entry with Door false has no Account. A
//     Request, if set, is on a fixed entry with Door true, is 32 lower-case
//     hex digits, and is on no other entry of the grant.
//   - The random entry needs a Wildcard. Its Names is not empty, each is
//     exactly one label under "<wildcard>.<zone>" whose own label is
//     names.RandomNameLen characters of lower-case letters and the digits 2
//     to 7, they are at most MaxRandomNames, and they are in strictly
//     ascending order. FirstPort and LastPort are from 1024 to 65535,
//     FirstPort is not above LastPort, and the block holds at most
//     MaxPortBlock ports, none of which a static or fixed entry with a port leads to.
//     Every other field of it is empty, the key and socket fields too.
//   - No more than MaxNames static and fixed entries.
//   - No name appears twice in the grant, in any entry.
//   - An entry of any other Kind is invalid.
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

// MarshalAs is Marshal of a copy of g whose Format is format. It leaves g
// as it is, OldestFormat too. A writer passes g.LowestFormat() to write a
// grant in the lowest format that can carry it.
func (g *Grant) MarshalAs(format int) ([]byte, error) {
	if g == nil {
		return nil, invalid(ruleNil)
	}
	c := *g
	c.Format = format
	return c.Marshal()
}

// LowestFormat returns the lowest format that can carry g: NewestFormat if g
// uses a field or shape that only format 2 has (a wildcard without an
// account, a fixed entry with an account of its own, or an entry with a
// request id), else 1. It reads no other field and does not validate g.
func (g *Grant) LowestFormat() int {
	if g == nil {
		return 1
	}
	if g.Wildcard != "" && g.WildcardAccount == nil {
		return NewestFormat
	}
	for i := range g.Entries {
		e := &g.Entries[i]
		if e.Request != "" || (e.Kind == KindFixed && e.Account != nil) {
			return NewestFormat
		}
	}
	return 1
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

// Owner returns the account that owns the entry e of g: the entry's own for
// a static name, if it has one; for a fixed name the entry's own if it has
// one (an unlisted portal in format 2), else the wildcard's; and the
// wildcard's for the random entry. It returns nil if the entry has no owner.
// The result points into g or e.
func (g *Grant) Owner(e *Entry) *Account {
	if g == nil || e == nil {
		return nil
	}
	switch e.Kind {
	case KindStatic:
		return e.Account
	case KindFixed:
		if e.Account != nil {
			return e.Account
		}
		return g.WildcardAccount
	case KindRandom:
		return g.WildcardAccount
	}
	return nil
}
