// Package link holds the rules of magic links (SPEC §6) as functions with
// no network, no disk and no clock: a link's token, the links and sessions
// of a portal, and what makes each usable. Blue gives it the time and the
// source of random bytes, saves what Encode returns, and does the rest.
//
// Nothing here logs. A Token and a session cookie's value are secrets:
// this package keeps only their hashes, and its errors and its String
// methods never hold one.
package link

import (
	"errors"
	"io"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

// The fixed spellings of SPEC §6.
const (
	// Path is where a link points and where its confirmation is posted.
	Path = "/.portalgun/link"
	// Prefix is the part of every name's address space that is blue's own
	// on a link name.
	Prefix = "/.portalgun/"
	// CookieName is the session cookie.
	CookieName = "__Host-portalgun.session"
	// SecretLen is the length of a token and of a session cookie's value:
	// 32 random bytes in base64url without padding.
	SecretLen = 43
)

// The defaults of SPEC §6, "Making a link".
const (
	DefaultTTL     = 24 * time.Hour
	DefaultUses    = 1
	DefaultSession = 12 * time.Hour
	DefaultIdle    = 2 * time.Hour
)

// Token is a link's token as it appears in the link: SecretLen characters
// of the base64url alphabet. It is compared as text and never decoded.
type Token struct{ s string }

// Reveal returns the token's characters, for the one place that prints a
// new link. There is deliberately no String method.
func (t Token) Reveal() string { return t.s }

// Hash is the SHA-256 hash of a token's or a cookie value's characters.
type Hash [32]byte

// Hash returns the token's hash.
func (t Token) Hash() Hash { panic("link: not built") }

// NewToken reads 32 bytes from rand and returns them as a token.
func NewToken(rand io.Reader) (Token, error) { panic("link: not built") }

// TokenFromQuery reads a token from a request's raw query, which must be,
// as text and in whole, "t=" followed by SecretLen characters of the
// base64url alphabet (A-Z a-z 0-9 - _). No query parser is used: a second
// parameter, a second t, an escape, padding or any other byte makes it not
// a token (SPEC §6, "The exchange").
func TokenFromQuery(rawQuery string) (Token, bool) { panic("link: not built") }

// TokenFromBody reads a token from the whole body of a confirmation, by
// the rule of TokenFromQuery.
func TokenFromBody(body []byte) (Token, bool) { panic("link: not built") }

// ID identifies a link or a session: 128 random bits as 32 lower-case
// hexadecimal digits. It is not a secret, and is unrelated to the token
// and the cookie.
type ID string

// NewID reads 16 bytes from rand.
func NewID(rand io.Reader) (ID, error) { panic("link: not built") }

// Valid reports whether id is 32 lower-case hexadecimal digits.
func (id ID) Valid() bool { panic("link: not built") }

// Options are what the maker of a link chose.
type Options struct {
	TTL     time.Duration // how long the link can be confirmed
	Uses    int           // how many confirmations it allows
	Session time.Duration // how long each session lives
	Idle    time.Duration // how long a session may go unused
	Payload string        // returned to the service with every request
}

// DefaultOptions returns the defaults, with no payload.
func DefaultOptions() Options {
	return Options{TTL: DefaultTTL, Uses: DefaultUses, Session: DefaultSession, Idle: DefaultIdle}
}

// Link is one link, as blue keeps it. It does not hold the token.
type Link struct {
	ID       ID
	Name     names.Name
	Payload  string
	Made     time.Time
	Expires  time.Time
	UsesLeft int
	Session  time.Duration
	Idle     time.Duration
}

// Session is one session, as blue keeps it. It does not hold the cookie.
type Session struct {
	ID      ID
	Link    ID
	Name    names.Name
	Payload string // the link's, as it was when the session was made
	Made    time.Time
	Expires time.Time
	Last    time.Time // the last request seen with it
}

// Unusable says why a token is not a usable link. Blue's log records it;
// the visitor is never told which (SPEC §6: one page for all).
type Unusable int

const (
	// Usable: the token is a link of that name that can be confirmed.
	Usable Unusable = iota
	// NotAToken: the query or body was not a token at all.
	NotAToken
	// Unknown: no link has that token.
	Unknown
	// OtherName: the link is for another name.
	OtherName
	// Expired: its time is over.
	Expired
	// Spent: it has no uses left.
	Spent
)

// String is a short fixed word for the log.
func (u Unusable) String() string { panic("link: not built") }

// Errors.
var (
	// ErrOptions: the options are outside what SPEC §6 allows.
	ErrOptions = errors.New("link: options not allowed")
	// ErrRandom: the source of random bytes failed.
	ErrRandom = errors.New("link: no random bytes")
	// ErrState: saved state could not be read back.
	ErrState = errors.New("link: saved state not valid")
)

// MaxState is the largest saved state Decode accepts, in bytes.
const MaxState = 16 << 20

// Store is every link and session of one portal. It is not safe for use
// by more than one goroutine: blue holds a lock around it.
//
// Blue changes a store by copy: Clone, change the copy, save the copy's
// Encode, and only then put the copy in the old one's place. A change that
// could not be saved is thereby never in force (SPEC §6: a use is counted
// and saved before the session cookie is sent).
type Store struct {
	// unexported: links by token hash, sessions by cookie hash
}

// NewStore returns an empty store.
func NewStore() *Store { panic("link: not built") }

// Clone returns a copy that shares nothing with s.
func (s *Store) Clone() *Store { panic("link: not built") }

// NewLink makes a link for name with options o at time now, and returns
// its token, which is not kept. Options are checked: TTL, Session and Idle
// more than 0, Uses at least 1, else ErrOptions. (Their upper limits and
// the payload's rule come with the step that adds the options to the
// command.)
func (s *Store) NewLink(name names.Name, o Options, now time.Time, rand io.Reader) (Token, Link, error) {
	panic("link: not built")
}

// Check reports whether t is a link of name that could be confirmed at
// now. It changes nothing: opening a link uses nothing (SPEC §6).
func (s *Store) Check(name names.Name, t Token, now time.Time) (Link, Unusable) {
	panic("link: not built")
}

// Confirm checks t as Check does and, if it is usable, counts one use and
// makes a new session, always a new one. It returns the session and its
// cookie's value (SecretLen characters), which is not kept. The session
// expires at now plus the link's Session, whatever the link's own expiry.
func (s *Store) Confirm(name names.Name, t Token, now time.Time, rand io.Reader) (Session, string, Unusable, error) {
	panic("link: not built")
}

// Lookup finds the live session of name whose cookie has this value. A
// session is live at now if now is before its Expires and less than its
// link's Idle after its Last. A session of another name is no session
// (SPEC §6: a session belongs to the name its link was for). A value that
// is not SecretLen base64url characters is no session. Lookup changes
// nothing; Touch records the use.
func (s *Store) Lookup(name names.Name, cookieValue string, now time.Time) (Session, bool) {
	panic("link: not built")
}

// Touch sets the session's Last to now, if now is later. It reports
// whether the session exists.
func (s *Store) Touch(id ID, now time.Time) bool { panic("link: not built") }

// Counts returns how many links and sessions of name are live at now.
func (s *Store) Counts(name names.Name, now time.Time) (links, sessions int) {
	panic("link: not built")
}

// Encode returns the store in its one saved form: JSON with a version,
// links and sessions in ascending order of ID, times in seconds since
// 1970, hashes in lower-case hexadecimal. It holds no token and no cookie
// value.
func (s *Store) Encode() ([]byte, error) { panic("link: not built") }

// Decode reads what Encode wrote, strictly: at most MaxState bytes, no
// unknown field, nothing after the value, every field valid, no ID or hash
// twice, every session's link present or not as it may be (a session may
// outlive its link). Anything else is ErrState, which never repeats the
// input.
func Decode(b []byte) (*Store, error) { panic("link: not built") }

// SessionCookie returns the value of the session cookie among a request's
// Cookie header lines. Exactly one cookie named CookieName, exactly, must
// be present: none, or two or more, in one line or several, is no session
// (SPEC §6).
func SessionCookie(cookieLines []string) (string, bool) { panic("link: not built") }
