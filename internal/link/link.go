// Package link holds the rules of magic links (SPEC §6) as functions with
// no network, no disk and no clock: a link's token, its identifier and its
// tagged hash, the options a link is made with, and what blue keeps of links
// itself: the record of uses spent and the sessions. Blue gives it the time,
// the source of random bytes and what the grant in force lists, saves what
// Encode returns, and does the rest.
//
// A link is made on the admin's host (SPEC §6, "Proposed for phase N"): the
// admin calls NewToken and NewID, shows the token once, and lists the
// identifier, Hash.Text and the options in the grant (grant.Link). Blue
// judges a token presented to it against that listing (Check, Confirm), and
// counts each use in its spent record, kept by the token's hash.
//
// Nothing here logs. A Token and a session cookie's value are secrets:
// this package keeps only their hashes, and its errors and its String
// methods never hold one.
package link

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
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

// hashTag is what a token's characters are hashed after, so that a link's
// hash is never a key's (SPEC §6, "Proposed for phase N", N-7).
const hashTag = "portalgun/link\x00"

// Token is a link's token as it appears in the link: SecretLen characters
// of the base64url alphabet. It is compared as text and never decoded.
type Token struct{ s string }

// Reveal returns the token's characters, for the one place that prints a
// new link. There is deliberately no String method.
func (t Token) Reveal() string { return t.s }

// Hash is a SHA-256 hash: of a token's characters after its tag (Token.Hash,
// what a grant lists), or of a session cookie's value alone (never in a
// grant).
type Hash [32]byte

// Hash returns the token's hash, as a grant lists it:
// SHA-256("portalgun/link\x00" ‖ the 43 characters).
func (t Token) Hash() Hash { return Hash(sha256.Sum256([]byte(hashTag + t.s))) }

// Text is the hash as a grant and the links file spell it: base64url
// without padding.
func (h Hash) Text() string { return signed.EncodeText(h[:]) }

// ParseHash reads a hash as Text writes it, and reports false for anything
// else.
func ParseHash(text string) (Hash, bool) {
	raw, ok := signed.DecodeText(text)
	if !ok || len(raw) != len(Hash{}) {
		return Hash{}, false
	}
	return Hash(raw), true
}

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

// The limits of SPEC §6, "Making a link", and of what blue keeps.
const (
	MaxTTL     = time.Duration(grant.CredentialWindow) * time.Second
	MaxUses    = grant.MaxLinkUses
	MaxSession = time.Duration(grant.MaxLinkSession) * time.Second
	// MaxSessions is the most live sessions of one name.
	MaxSessions = grant.MaxSessionsPerName
	// MaxSpent is the most records of spent uses blue keeps; a confirmation
	// that needs one more is refused (Full).
	MaxSpent = 4096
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
// grant.ValidPayload. Anything else is ErrOptions.
func (o Options) Validate() error {
	switch {
	case !wholeSeconds(o.TTL, MaxTTL),
		o.Uses < 1 || o.Uses > MaxUses,
		!wholeSeconds(o.Session, MaxSession),
		!wholeSeconds(o.Idle, o.Session),
		!grant.ValidPayload(o.Payload):
		return ErrOptions
	}
	return nil
}

// wholeSeconds reports whether d is a whole number of seconds, more than 0
// and at most max.
func wholeSeconds(d, max time.Duration) bool {
	return d > 0 && d <= max && d%time.Second == 0
}

// Place is where a link name led when a session was made: its entry's access
// and destination (exactly one of Port and Socket). A session lives only
// while its name leads to the same place.
type Place struct {
	Access grant.Access
	Port   int
	Socket string
}

// Listed is a link as the grant in force lists it under the name a token
// was presented on, with the place that name leads to.
type Listed struct {
	ID      ID
	Since   int64 // the serial of the grant that first listed it
	Expires int64 // seconds since 1970
	Uses    int
	Session time.Duration
	Idle    time.Duration
	Payload string
	Place   Place
}

// Window is what bounds every link at once: links first listed before
// LinksFrom are lost (blue's record of uses was lost after they were
// listed), nothing is usable at or after CredentialsUntil (the grant in
// force's), and while Unsaved (the grant in force is not recorded in blue's
// memory) no link is confirmed.
type Window struct {
	LinksFrom        int64
	CredentialsUntil int64
	Unsaved          bool
}

// Session is one session, as blue keeps it. It does not hold the cookie.
type Session struct {
	ID      ID
	Link    ID // the link that made it
	Name    names.Name
	Place   Place  // where the name led at confirmation
	Payload string // the link's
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
	// Unknown: the grant in force lists no link with that hash under the
	// name (a link of another name included).
	Unknown
	// Lost: the link was first listed before LinksFrom.
	Lost
	// Expired: its time is over.
	Expired
	// Spent: its uses are all counted.
	Spent
	// Ended: the grant in force's credentials are over.
	Ended
	// Unsaved: the grant in force is not recorded; no link is confirmed.
	Unsaved
	// Full: blue's record of spent uses has no room for one more link.
	Full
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
	case Lost:
		return "lost"
	case Expired:
		return "expired"
	case Spent:
		return "spent"
	case Ended:
		return "ended"
	case Unsaved:
		return "unsaved"
	case Full:
		return "full"
	}
	return "invalid"
}

// Errors.
var (
	// ErrOptions: the options are outside what SPEC §6 allows.
	ErrOptions = errors.New("link: options not allowed")
	// ErrRandom: the source of random bytes failed.
	ErrRandom = errors.New("link: no random bytes")
	// ErrSessionsFull: the name has MaxSessions live sessions.
	ErrSessionsFull = errors.New("link: the name has as many sessions as it may")
	// ErrState: saved state could not be read back.
	ErrState = errors.New("link: saved state not valid")
	// ErrVersion: saved state is of another version than this program
	// writes.
	ErrVersion = errors.New("link: saved state of another version")
)

// MaxState is the largest saved state Decode accepts, and Encode writes, in
// bytes.
const MaxState = 16 << 20

// spentRec is what blue keeps of a link's uses: how many are counted, and
// until when the record is kept, by blue's time: the latest expiry the link
// was confirmed or listed under.
type spentRec struct {
	Used  int
	Until int64
}

// Store is what blue keeps of links: the record of spent uses, by the hash
// of the link's token, and the sessions, by the hash of their cookie's value.
// It is not safe for use by more than one goroutine: blue holds a lock
// around it.
//
// Blue changes a store by copy for a use: Clone, change the copy, save the
// copy's Encode, and only then put the copy in the old one's place. A use
// that could not be saved is thereby never counted, and makes no session
// (SPEC §6: a use is counted and saved before the session cookie is sent).
//
// The store also carries, so that its file vouches for itself, the serial
// below which blue refuses links (LinksFrom, which blue's memory holds too)
// and how many uses it has counted in all (Confirmed), which blue's memory
// records after each use: a file that holds fewer is from an older moment.
type Store struct {
	spent     map[Hash]spentRec
	sessions  map[Hash]sessionRec
	linksFrom int64
	confirmed int64
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{spent: map[Hash]spentRec{}, sessions: map[Hash]sessionRec{}}
}

// Clone returns a copy that shares nothing with s.
func (s *Store) Clone() *Store {
	c := NewStore()
	for h, r := range s.spent {
		c.spent[h] = r
	}
	for h, r := range s.sessions {
		c.sessions[h] = r
	}
	c.linksFrom, c.confirmed = s.linksFrom, s.confirmed
	return c
}

// LinksFrom is the serial below which the store's record of spent uses does
// not vouch for links (SPEC §6, "Proposed for phase N", N-30): 0 for none.
func (s *Store) LinksFrom() int64 { return s.linksFrom }

// RaiseLinksFrom raises LinksFrom to n, if n is higher: it only goes up.
func (s *Store) RaiseLinksFrom(n int64) { s.linksFrom = max(s.linksFrom, n) }

// Confirmed is how many uses the store has counted since its record began.
func (s *Store) Confirmed() int64 { return s.confirmed }

// RaiseConfirmed raises Confirmed to n, if n is higher: a record begun anew
// carries on from the count blue's memory holds.
func (s *Store) RaiseConfirmed(n int64) { s.confirmed = max(s.confirmed, n) }

// Used returns how many uses of the link whose token hashes to h the record
// holds: 0 if none.
func (s *Store) Used(h Hash) int { return s.spent[h].Used }

// Check reports whether t is a usable link at now, l being the link with
// t's hash that the grant in force lists under the name it was presented on
// (nil if none) and w the window: in this order, Unknown for none, Lost if
// it was first listed before w.LinksFrom, Expired at or after its expiry,
// Spent if its uses are all counted, Ended at or after w.CredentialsUntil,
// and Unsaved while w.Unsaved. It changes nothing: opening a link uses
// nothing (SPEC §6).
func (s *Store) Check(t Token, l *Listed, w Window, now time.Time) Unusable {
	at := now.Unix()
	switch {
	case l == nil:
		return Unknown
	case l.Since < w.LinksFrom:
		return Lost
	case at >= l.Expires:
		return Expired
	case s.spent[t.Hash()].Used >= l.Uses:
		return Spent
	case at >= w.CredentialsUntil:
		return Ended
	case w.Unsaved:
		return Unsaved
	}
	return Usable
}

// Confirm checks t as Check does and, if it is usable, counts one use in
// the record (whose expiry is raised to the link's, if later) and makes a
// new session of name, always a new one, at the link's place. It returns
// the session and its cookie's value (SecretLen characters), which is not
// kept. The session expires at now plus the link's Session, whatever the
// link's own expiry. A link with no record when the record holds MaxSpent
// is Full; a name that has MaxSessions sessions live at now gets no more
// (ErrSessionsFull, with Usable). Neither counts a use, and nothing is
// ended to make room.
func (s *Store) Confirm(name names.Name, t Token, l *Listed, w Window, now time.Time, rand io.Reader) (Session, string, Unusable, error) {
	if u := s.Check(t, l, w, now); u != Usable {
		return Session{}, "", u, nil
	}
	h := t.Hash()
	rec, had := s.spent[h]
	if !had && len(s.spent) >= MaxSpent {
		return Session{}, "", Full, nil
	}
	if s.Live(name, now) >= MaxSessions {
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
	ch := hashOf(c.Reveal())
	if _, dup := s.sessions[ch]; dup || s.sessionIDUsed(id) {
		// Only a broken source of bytes repeats itself.
		return Session{}, "", Usable, ErrRandom
	}
	rec.Used++
	rec.Until = max(rec.Until, l.Expires)
	s.spent[h] = rec
	s.confirmed++
	sess := Session{
		ID: id, Link: l.ID, Name: name, Place: l.Place, Payload: l.Payload,
		Made: now, Expires: now.Add(l.Session), Last: now,
	}
	s.sessions[ch] = sessionRec{Session: sess, Idle: l.Idle}
	return sess, c.Reveal(), Usable, nil
}

// Lookup finds the live session of name whose cookie has this value. A
// session is live at now if now is before its Expires and less than its
// link's Idle after its Last. A session of another name is no session
// (SPEC §6: a session belongs to the name its link was for). A value that
// is not SecretLen base64url characters is no session. Lookup changes
// nothing; Touch records the use. Whether the grant in force still keeps
// the session is the caller's to judge (Keeps).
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

// Live returns how many sessions of name are live at now.
func (s *Store) Live(name names.Name, now time.Time) int {
	n := 0
	for _, r := range s.sessions {
		if r.Name == name && r.live(now) {
			n++
		}
	}
	return n
}

// LiveByLink returns, for each link that has sessions live at now, how
// many.
func (s *Store) LiveByLink(now time.Time) map[ID]int {
	out := map[ID]int{}
	for _, r := range s.sessions {
		if r.live(now) {
			out[r.Link]++
		}
	}
	return out
}

// Served is what a grant accepted says of one link name: where it leads,
// and the identifiers of the links it lists under it.
type Served struct {
	Place Place
	Links map[ID]bool
}

// Keeps reports whether cur, what the grant says of a session's name, keeps
// the session: the name leads to the same place, and still lists the
// session's link (SPEC §6, "Proposed for phase N").
func (cur Served) Keeps(sess Session) bool {
	return cur.Place == sess.Place && cur.Links[sess.Link]
}

// EndOthers ends every session, live or not, that current does not keep:
// its name is not in current (no longer served, or its mode has no link),
// or current's entry for it does not keep it (Served.Keeps). It returns the
// IDs of the sessions it ended, in ascending order. The record of spent uses
// is never touched: a use stays counted whatever a grant says.
func (s *Store) EndOthers(current map[names.Name]Served) (ended []ID) {
	for h, r := range s.sessions {
		if cur, ok := current[r.Name]; !ok || !cur.Keeps(r.Session) {
			delete(s.sessions, h)
			ended = append(ended, r.ID)
		}
	}
	sortIDs(ended)
	return ended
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

// Prune removes every session that is not live at now, and returns their
// IDs, so that blue can close what they had open; and every record of spent
// uses whose expiry has come at now. listed holds, by hash, the expiry of
// each link the grant last accepted lists: a record of a link listed with a
// later expiry is first kept until that one, so that a link listed again
// never finds its uses forgotten while it can still be confirmed.
func (s *Store) Prune(now time.Time, listed map[Hash]int64) (ended []ID) {
	at := now.Unix()
	for h, r := range s.spent {
		if e, ok := listed[h]; ok && e > r.Until {
			r.Until = e
			s.spent[h] = r
		}
		if at >= r.Until {
			delete(s.spent, h)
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

// Encode returns the store in its one saved form, version 3: JSON with the
// records of spent uses in ascending order of hash and the sessions in
// ascending order of ID, times in seconds since 1970, hashes in base64url.
// It holds no token and no cookie value. A store whose form would be longer
// than MaxState is ErrState: blue never saves what it could not read back.
func (s *Store) Encode() ([]byte, error) { return s.encode() }

// Decode reads what Encode wrote, strictly: at most MaxState bytes, no
// unknown field, nothing after the value, every field valid, no hash and no
// session ID twice, at most MaxSpent records, and one spelling only (what is
// read, saved again, is the same bytes). A file of another version is
// ErrVersion; anything else is ErrState. Neither repeats the input.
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
