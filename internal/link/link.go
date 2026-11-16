// Package link holds the rules of magic links (SPEC §6) as functions with
// no network, no disk and no clock: a link's token, the links and sessions
// of a machine, and what makes each usable. Blue gives it the time and the
// source of random bytes, saves what Encode returns, and does the rest.
//
// Nothing here logs. A Token and a session cookie's value are secrets:
// this package keeps only their hashes, and its errors and its String
// methods never hold one.
package link

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sort"
	"strings"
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
func (t Token) Hash() Hash { return hashOf(t.s) }

// NewToken reads 32 bytes from rand and returns them as a token.
func NewToken(rand io.Reader) (Token, error) {
	b, err := readRandom(rand, 32)
	if err != nil {
		return Token{}, err
	}
	return Token{s: base64.RawURLEncoding.EncodeToString(b)}, nil
}

// TokenFromQuery reads a token from a request's raw query, which must be,
// as text and in whole, "t=" followed by SecretLen characters of the
// base64url alphabet (A-Z a-z 0-9 - _). No query parser is used: a second
// parameter, a second t, an escape, padding or any other byte makes it not
// a token (SPEC §6, "The exchange").
func TokenFromQuery(rawQuery string) (Token, bool) {
	const p = "t="
	if len(rawQuery) != len(p)+SecretLen || rawQuery[:len(p)] != p {
		return Token{}, false
	}
	if !validSecret(rawQuery[len(p):]) {
		return Token{}, false
	}
	return Token{s: rawQuery[len(p):]}, true
}

// TokenFromBody reads a token from the whole body of a confirmation, by
// the rule of TokenFromQuery.
func TokenFromBody(body []byte) (Token, bool) { return TokenFromQuery(string(body)) }

// ID identifies a link or a session: 128 random bits as 32 lower-case
// hexadecimal digits. It is not a secret, and is unrelated to the token
// and the cookie.
type ID string

// NewID reads 16 bytes from rand.
func NewID(rand io.Reader) (ID, error) {
	b, err := readRandom(rand, 16)
	if err != nil {
		return "", err
	}
	return ID(hex.EncodeToString(b)), nil
}

// Valid reports whether id is 32 lower-case hexadecimal digits.
func (id ID) Valid() bool {
	if len(id) != 32 {
		return false
	}
	return isLowerHex(string(id))
}

// The limits of SPEC §6, "Making a link".
const (
	MaxTTL      = 7 * 24 * time.Hour
	MaxUses     = 10
	MaxSession  = 7 * 24 * time.Hour
	MaxPayload  = 1024 // bytes
	MaxLinks    = 256  // live links of one name
	MaxSessions = 1024 // live sessions of one name
)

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

// Filled returns o with a default in place of each of TTL, Uses, Session
// and Idle that is zero. Idle's default is DefaultIdle, or the session's
// lifetime if that is shorter, so that a short session given without an
// idle timeout is valid.
func (o Options) Filled() Options {
	if o.TTL == 0 {
		o.TTL = DefaultTTL
	}
	if o.Uses == 0 {
		o.Uses = DefaultUses
	}
	if o.Session == 0 {
		o.Session = DefaultSession
	}
	if o.Idle == 0 {
		o.Idle = min(DefaultIdle, o.Session)
	}
	return o
}

// Validate checks o against SPEC §6: TTL more than 0 and at most MaxTTL;
// Uses from 1 to MaxUses; Session more than 0 and at most MaxSession; Idle
// more than 0 and at most Session; each a whole number of seconds; Payload
// at most MaxPayload bytes, every byte printable ASCII (0x20 to 0x7E),
// neither beginning nor ending with a space. Anything else is ErrOptions.
func (o Options) Validate() error {
	switch {
	case !wholeSeconds(o.TTL, MaxTTL),
		o.Uses < 1 || o.Uses > MaxUses,
		!wholeSeconds(o.Session, MaxSession),
		!wholeSeconds(o.Idle, o.Session),
		!validPayload(o.Payload):
		return ErrOptions
	}
	return nil
}

// wholeSeconds reports whether d is a whole number of seconds, more than 0
// and at most max.
func wholeSeconds(d, max time.Duration) bool {
	return d > 0 && d <= max && d%time.Second == 0
}

// validPayload reports whether p is at most MaxPayload bytes of printable
// ASCII, neither beginning nor ending with a space.
func validPayload(p string) bool {
	if len(p) > MaxPayload {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7E {
			return false
		}
	}
	return !strings.HasPrefix(p, " ") && !strings.HasSuffix(p, " ")
}

// Entry is what a link and its sessions were made under: the generation of
// the name's entry in the grant, and the name's account, its name and its
// number, or none (Account empty, UID 0). Blue ends every link and session
// whose Entry is not the one in force (SPEC §6, "a change to the name ends
// its links"): an Entry is compared whole, with ==.
type Entry struct {
	Generation uint64
	Account    string
	UID        uint32
}

// Valid reports whether e could be a link entry's: a generation of at least
// 1, and either no account (an empty name and number 0) or an account name
// of the grant's pattern, ^[a-z_][a-z0-9_-]{0,31}$.
func (e Entry) Valid() bool {
	if e.Generation < 1 {
		return false
	}
	if e.Account == "" {
		return e.UID == 0
	}
	return validAccountName(e.Account)
}

func validAccountName(s string) bool {
	if len(s) < 1 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c == '_':
		case i > 0 && (c >= '0' && c <= '9' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// Link is one link, as blue keeps it. It does not hold the token.
type Link struct {
	ID       ID
	Name     names.Name
	Entry    Entry // the entry of the grant it was made under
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
	Entry   Entry  // its link's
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
	// OtherEntry: it was made under an entry of the name that is no longer
	// the one in force.
	OtherEntry
)

// String is a short fixed word for the log.
func (u Unusable) String() string {
	switch u {
	case Usable:
		return "usable"
	case NotAToken:
		return "not-a-token"
	case Unknown:
		return "unknown"
	case OtherName:
		return "other-name"
	case Expired:
		return "expired"
	case Spent:
		return "spent"
	case OtherEntry:
		return "other-entry"
	}
	return "invalid"
}

// Errors.
var (
	// ErrOptions: the options are outside what SPEC §6 allows.
	ErrOptions = errors.New("link: options not allowed")
	// ErrRandom: the source of random bytes failed.
	ErrRandom = errors.New("link: no random bytes")
	// ErrLinksFull: the name has MaxLinks live links.
	ErrLinksFull = errors.New("link: the name has as many links as it may")
	// ErrSessionsFull: the name has MaxSessions live sessions.
	ErrSessionsFull = errors.New("link: the name has as many sessions as it may")
	// ErrState: saved state could not be read back.
	ErrState = errors.New("link: saved state not valid")
)

// MaxState is the largest saved state Decode accepts, in bytes.
const MaxState = 16 << 20

// Store is every link and session of one machine. It is not safe for use
// by more than one goroutine: blue holds a lock around it.
//
// Blue changes a store by copy: Clone, change the copy, save the copy's
// Encode, and only then put the copy in the old one's place. A change that
// could not be saved is thereby never in force (SPEC §6: a use is counted
// and saved before the session cookie is sent).
type Store struct {
	links    map[Hash]Link       // by the hash of the token
	sessions map[Hash]sessionRec // by the hash of the cookie's value
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{links: map[Hash]Link{}, sessions: map[Hash]sessionRec{}}
}

// Clone returns a copy that shares nothing with s.
func (s *Store) Clone() *Store {
	c := NewStore()
	for h, l := range s.links {
		c.links[h] = l
	}
	for h, r := range s.sessions {
		c.sessions[h] = r
	}
	return c
}

// NewLink makes a link for name, under the name's entry e, with options o
// at time now, and returns its token, which is not kept. The options must
// pass Validate, and e too (ErrOptions). A name that has MaxLinks links live
// at now gets no more (ErrLinksFull): nothing is ended to make room.
func (s *Store) NewLink(name names.Name, e Entry, o Options, now time.Time, rand io.Reader) (Token, Link, error) {
	if err := o.Validate(); err != nil {
		return Token{}, Link{}, err
	}
	if !e.Valid() {
		return Token{}, Link{}, ErrOptions
	}
	if n, _ := s.Counts(name, now); n >= MaxLinks {
		return Token{}, Link{}, ErrLinksFull
	}
	id, err := NewID(rand)
	if err != nil {
		return Token{}, Link{}, err
	}
	t, err := NewToken(rand)
	if err != nil {
		return Token{}, Link{}, err
	}
	h := t.Hash()
	if _, dup := s.links[h]; dup || s.linkIDUsed(id) {
		// Only a broken source of bytes repeats itself.
		return Token{}, Link{}, ErrRandom
	}
	l := Link{
		ID: id, Name: name, Entry: e, Payload: o.Payload,
		Made: now, Expires: now.Add(o.TTL), UsesLeft: o.Uses,
		Session: o.Session, Idle: o.Idle,
	}
	s.links[h] = l
	return t, l, nil
}

// Check reports whether t is a link of name that could be confirmed at
// now. It changes nothing: opening a link uses nothing (SPEC §6).
func (s *Store) Check(name names.Name, t Token, now time.Time) (Link, Unusable) {
	l, ok := s.links[t.Hash()]
	if !ok {
		return Link{}, Unknown
	}
	if l.Name != name {
		return Link{}, OtherName
	}
	if !now.Before(l.Expires) {
		return Link{}, Expired
	}
	if l.UsesLeft < 1 {
		return Link{}, Spent
	}
	return l, Usable
}

// Confirm checks t as Check does and, if it is usable, counts one use and
// makes a new session, always a new one, under the link's Entry. It returns the session and its
// cookie's value (SecretLen characters), which is not kept. The session
// expires at now plus the link's Session, whatever the link's own expiry.
// A name that has MaxSessions sessions live at now gets no more
// (ErrSessionsFull, with Usable): no use is counted and nothing is ended
// to make room.
func (s *Store) Confirm(name names.Name, t Token, now time.Time, rand io.Reader) (Session, string, Unusable, error) {
	l, u := s.Check(name, t, now)
	if u != Usable {
		return Session{}, "", u, nil
	}
	if _, n := s.Counts(name, now); n >= MaxSessions {
		return Session{}, "", Usable, ErrSessionsFull
	}
	id, err := NewID(rand)
	if err != nil {
		return Session{}, "", Usable, err
	}
	c, err := NewToken(rand)
	if err != nil {
		return Session{}, "", Usable, err
	}
	h := c.Hash()
	if _, dup := s.sessions[h]; dup || s.sessionIDUsed(id) {
		return Session{}, "", Usable, ErrRandom
	}
	th := t.Hash()
	l.UsesLeft--
	s.links[th] = l
	sess := Session{
		ID: id, Link: l.ID, Name: name, Entry: l.Entry, Payload: l.Payload,
		Made: now, Expires: now.Add(l.Session), Last: now,
	}
	s.sessions[h] = sessionRec{Session: sess, Idle: l.Idle}
	return sess, c.Reveal(), Usable, nil
}

// Lookup finds the live session of name whose cookie has this value. A
// session is live at now if now is before its Expires and less than its
// link's Idle after its Last. A session of another name is no session
// (SPEC §6: a session belongs to the name its link was for). A value that
// is not SecretLen base64url characters is no session. Lookup changes
// nothing; Touch records the use.
func (s *Store) Lookup(name names.Name, cookieValue string, now time.Time) (Session, bool) {
	if !validSecret(cookieValue) {
		return Session{}, false
	}
	r, ok := s.sessions[hashOf(cookieValue)]
	if !ok || r.Name != name || !r.live(now) {
		return Session{}, false
	}
	return r.Session, true
}

// Touch sets the session's Last to now, if now is later. It reports
// whether the session exists.
func (s *Store) Touch(id ID, now time.Time) bool {
	for h, r := range s.sessions {
		if r.ID != id {
			continue
		}
		if now.After(r.Last) {
			r.Last = now
			s.sessions[h] = r
		}
		return true
	}
	return false
}

// Holds reports whether the store holds a link whose token hashes to h with
// a use left, whatever its expiry.
func (s *Store) Holds(h Hash) bool {
	l, ok := s.links[h]
	return ok && l.UsesLeft >= 1
}

// Counts returns how many links and sessions of name are live at now.
func (s *Store) Counts(name names.Name, now time.Time) (links, sessions int) {
	for _, l := range s.links {
		if l.Name == name && now.Before(l.Expires) && l.UsesLeft >= 1 {
			links++
		}
	}
	for _, r := range s.sessions {
		if r.Name == name && r.live(now) {
			sessions++
		}
	}
	return links, sessions
}

// Listing is the live links and sessions of one name, each in ascending
// order of ID. A session whose link is no longer live is still listed,
// with that link's ID.
type Listing struct {
	Links    []Link
	Sessions []Session
}

// List returns the links and sessions of name that are live at now.
func (s *Store) List(name names.Name, now time.Time) Listing {
	var out Listing
	for _, l := range s.links {
		if l.Name == name && now.Before(l.Expires) && l.UsesLeft >= 1 {
			out.Links = append(out.Links, l)
		}
	}
	for _, r := range s.sessions {
		if r.Name == name && r.live(now) {
			out.Sessions = append(out.Sessions, r.Session)
		}
	}
	sort.Slice(out.Links, func(i, j int) bool { return out.Links[i].ID < out.Links[j].ID })
	sort.Slice(out.Sessions, func(i, j int) bool { return out.Sessions[i].ID < out.Sessions[j].ID })
	return out
}

// Revoke ends the link of name with this ID, live or not, and every
// session made by it, live or not, and returns the IDs of the sessions it
// ended. found is false, and nothing changes, if name has neither a link
// nor a session of that link ID. A link or session of another name is
// never touched (SPEC §6).
func (s *Store) Revoke(name names.Name, id ID) (ended []ID, found bool) {
	for h, l := range s.links {
		if l.ID == id && l.Name == name {
			delete(s.links, h)
			found = true
		}
	}
	for h, r := range s.sessions {
		if r.Link == id && r.Name == name {
			delete(s.sessions, h)
			ended = append(ended, r.ID)
			found = true
		}
	}
	sortIDs(ended)
	return ended, found
}

// RevokeAll ends every link and session of name and returns the IDs of the
// sessions it ended. It is also what a change to the name's entry in the
// grant does (SPEC §6: "ended by a change").
func (s *Store) RevokeAll(name names.Name) (ended []ID) {
	for h, l := range s.links {
		if l.Name == name {
			delete(s.links, h)
		}
	}
	for h, r := range s.sessions {
		if r.Name == name {
			delete(s.sessions, h)
			ended = append(ended, r.ID)
		}
	}
	sortIDs(ended)
	return ended
}

// EndOthers ends every link and session whose name is not in current, or
// whose Entry is not current's entry for its name, live or not, and returns
// the IDs of the sessions it ended and, in ascending order of their text,
// the names of which it ended anything. Blue gives it the link entries of
// the grant it last accepted (SPEC §6, "a change to the name ends its
// links"): whatever a store holds that was made under another entry, or
// under none, cannot outlive it.
func (s *Store) EndOthers(current map[names.Name]Entry) (ended []ID, gone []names.Name) {
	keeps := func(n names.Name, e Entry) bool {
		c, ok := current[n]
		return ok && c == e
	}
	seen := map[names.Name]bool{}
	for h, l := range s.links {
		if !keeps(l.Name, l.Entry) {
			delete(s.links, h)
			seen[l.Name] = true
		}
	}
	for h, r := range s.sessions {
		if !keeps(r.Name, r.Entry) {
			delete(s.sessions, h)
			ended = append(ended, r.ID)
			seen[r.Name] = true
		}
	}
	for n := range seen {
		gone = append(gone, n)
	}
	slices.SortFunc(gone, func(a, b names.Name) int { return strings.Compare(a.String(), b.String()) })
	sortIDs(ended)
	return ended, gone
}

// End ends one session (signing out, or a new confirmation replacing it).
// It reports whether the session existed.
func (s *Store) End(id ID) bool {
	for h, r := range s.sessions {
		if r.ID == id {
			delete(s.sessions, h)
			return true
		}
	}
	return false
}

// Prune removes every link that is spent or expired at now, and every
// session that is not live at now, and returns the IDs of the sessions it
// removed, so that blue can close what they had open. A session outlives
// the removal of its link.
func (s *Store) Prune(now time.Time) (ended []ID) {
	for h, l := range s.links {
		if !now.Before(l.Expires) || l.UsesLeft < 1 {
			delete(s.links, h)
		}
	}
	for h, r := range s.sessions {
		if !r.live(now) {
			delete(s.sessions, h)
			ended = append(ended, r.ID)
		}
	}
	sortIDs(ended)
	return ended
}

func sortIDs(ids []ID) { sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] }) }

// Encode returns the store in its one saved form: JSON with a version,
// links and sessions in ascending order of ID, times in seconds since
// 1970, hashes in lower-case hexadecimal, and each link's and session's
// Entry. It holds no token and no cookie value.
func (s *Store) Encode() ([]byte, error) { return s.encode() }

// Decode reads what Encode wrote, strictly: at most MaxState bytes, no
// unknown field, nothing after the value, every field valid, no ID or hash
// twice, every link and session with its entry (a file written before
// links recorded their entry is refused whole, so that nothing in it can
// pass for a link of some entry), every session's link present or not as it may be (a session may
// outlive its link). Anything else is ErrState, which never repeats the
// input.
func Decode(b []byte) (*Store, error) { return decode(b) }

// SessionCookie returns the value of the session cookie among a request's
// Cookie header lines. Exactly one cookie named CookieName, exactly, must
// be present: none, or two or more, in one line or several, is no session
// (SPEC §6).
//
// A line is split at its semicolons, and a cookie's name is what stands
// before its first equals sign, as a browser writes them. Nothing else is
// parsed, and no cookie's form is judged: another cookie, which the service
// or a sibling name may have set with any value, cannot cost a visitor the
// session. Blue alone reads this cookie, so this is its whole definition.
func SessionCookie(cookieLines []string) (string, bool) {
	value, found := "", false
	for _, line := range cookieLines {
		for part := range strings.SplitSeq(line, ";") {
			name, v, ok := strings.Cut(strings.Trim(part, " \t"), "=")
			if !ok || name != CookieName {
				continue
			}
			if found {
				return "", false
			}
			value, found = v, true
		}
	}
	return value, found
}
