// Package key holds the rules of keys as functions with no network, no disk
// and no clock: a key's secret, the keys of a machine, what makes each usable,
// and how a request-target is split into the characters that may be a key and
// the rest. A key is the machine counterpart of a magic link (package link).
// Blue gives it the time and the source of random bytes, saves what Encode
// returns, and does the rest.
//
// Nothing here logs. A Secret is a secret: this package keeps only its hash,
// and its errors and its String methods never hold one.
package key

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

// SecretLen is the length of a key: 32 random bytes in base64url without
// padding.
const SecretLen = 43

// The limits.
const (
	MaxPayload = 1024 // bytes
	MaxKeys    = 64   // live keys of one name
	MaxNames   = 40   // names that may hold keys in one saved state: the most names a grant holds
	MaxTarget  = 8192 // bytes of a request-target that may be a key target
)

// The two modes a key may be made under (the grant's spellings).
const (
	ModeKey     = "key"
	ModeLinkKey = "link,key"
)

// The two kinds of destination.
const (
	DestPort   = "port"
	DestSocket = "socket"
)

// Secret is a key as it is given to its holder: SecretLen characters of the
// base64url alphabet. It is compared as text, by its hash, and never decoded.
type Secret struct{ s string }

// Reveal returns the secret's characters, for the one place that prints a new
// key. There is deliberately no String method.
func (t Secret) Reveal() string { return t.s }

// Hash is the SHA-256 hash of a key's characters.
type Hash [32]byte

// Hash returns the secret's hash.
func (t Secret) Hash() Hash { return hashOf(t.s) }

// HashOf hashes a candidate taken from a request. It reports false, and
// returns no hash, unless text is exactly SecretLen characters of the
// base64url alphabet (A-Z a-z 0-9 - _).
func HashOf(text string) (Hash, bool) {
	if !validSecret(text) {
		return Hash{}, false
	}
	return hashOf(text), true
}

func newSecret(rand io.Reader) (Secret, error) {
	b, err := readRandom(rand, 32)
	if err != nil {
		return Secret{}, err
	}
	return Secret{s: base64.RawURLEncoding.EncodeToString(b)}, nil
}

func newID(rand io.Reader) (string, error) {
	b, err := readRandom(rand, 16)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func validID(id string) bool { return len(id) == 32 && isLowerHex(id) }

// Entry is the grant entry a key was made under. Keys whose Entry is not the
// name's current one are ended (compared whole with ==).
type Entry struct {
	Generation uint64 // the entry's key generation, at least 1
	Account    string // the name's account
	UID        uint32
	Mode       string // "key" or "link,key"
	Dest       string // "port" or "socket": the destination's kind
}

// Valid reports whether e could be a key entry's: a generation of at least 1;
// either no account (an empty name and number 0) or an account name of the
// grant's pattern, ^[a-z_][a-z0-9_-]{0,31}$, and a number other than 0 and
// 65534; a mode of ModeKey or ModeLinkKey;
// and a destination of DestPort or DestSocket.
func (e Entry) Valid() bool {
	if e.Generation < 1 {
		return false
	}
	if e.Mode != ModeKey && e.Mode != ModeLinkKey {
		return false
	}
	if e.Dest != DestPort && e.Dest != DestSocket {
		return false
	}
	if e.Account == "" {
		return e.UID == 0
	}
	// The grant's account rule: neither root's number nor nobody's.
	return e.UID != 0 && e.UID != 65534 && validAccountName(e.Account)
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

// Key is one key, as blue keeps it. It does not hold the secret. ID is made
// as a link's identifier is (32 lower-case hexadecimal digits); it is what the
// service is told, and is not secret.
type Key struct {
	ID      string
	Name    string
	Entry   Entry  // the entry of the grant it was made under
	Made    int64  // seconds since 1970
	Expires int64  // seconds since 1970; 0 means until revoked
	Payload string // returned to the service with every request
}

func (k Key) live(now time.Time) bool { return k.Expires == 0 || now.Unix() < k.Expires }

// Errors.
var (
	// ErrOptions: what the maker of a key chose is not allowed.
	ErrOptions = errors.New("key: options not allowed")
	// ErrRandom: the source of random bytes failed.
	ErrRandom = errors.New("key: no random bytes")
	// ErrKeysFull: the name has MaxKeys live keys.
	ErrKeysFull = errors.New("key: the name has as many keys as it may")
	// ErrState: saved state could not be read back.
	ErrState = errors.New("key: saved state not valid")
)

// Store is every key of one machine. It is not safe for use by more than one
// goroutine: blue holds a lock around it, and changes a store by copy as it
// does link's (Clone, change the copy, save its Encode, then put it in force).
type Store struct {
	keys map[Hash]Key // by the hash of the secret
}

// NewStore returns an empty store.
func NewStore() *Store { return &Store{keys: map[Hash]Key{}} }

// Clone returns a copy that shares nothing with s.
func (s *Store) Clone() *Store {
	c := NewStore()
	for h, k := range s.keys {
		c.keys[h] = k
	}
	return c
}

// New makes a key for name under entry e at time now, and returns its secret,
// which is not kept. ttl is how long it lives, or 0 for the longest life the
// name carries: maxTTL if that is set (not 0), else until revoked. A ttl over
// a maxTTL that is set, a negative ttl or maxTTL, a ttl or maxTTL that is not
// a whole number of seconds, an invalid entry or name, and a payload that is
// not at most MaxPayload bytes of printable ASCII (0x20 to 0x7E) neither
// beginning nor ending with a space, are all ErrOptions. A name that has
// MaxKeys keys live at now gets no more (ErrKeysFull): no live key is ended
// to make room, but when the name holds MaxKeys keys, those that have expired
// at now are removed first.
func (s *Store) New(name string, e Entry, ttl, maxTTL time.Duration, payload string, now time.Time, rand io.Reader) (Secret, Key, error) {
	if !validName(name) || !e.Valid() || !validPayload(payload) ||
		ttl < 0 || maxTTL < 0 || ttl%time.Second != 0 || maxTTL%time.Second != 0 ||
		(maxTTL > 0 && ttl > maxTTL) {
		return Secret{}, Key{}, ErrOptions
	}
	if s.Counts()[name] >= MaxKeys {
		// Keys that have expired are ended to make room, so that the
		// store never holds more than MaxKeys of a name and what is saved
		// is read back whole.
		s.pruneName(name, now)
	}
	if s.Counts()[name] >= MaxKeys {
		return Secret{}, Key{}, ErrKeysFull
	}
	if ttl == 0 {
		ttl = maxTTL
	}
	id, err := newID(rand)
	if err != nil {
		return Secret{}, Key{}, err
	}
	sec, err := newSecret(rand)
	if err != nil {
		return Secret{}, Key{}, err
	}
	h := sec.Hash()
	if _, dup := s.keys[h]; dup || s.idUsed(id) {
		// Only a broken source of bytes repeats itself.
		return Secret{}, Key{}, ErrRandom
	}
	k := Key{ID: id, Name: name, Entry: e, Made: now.Unix(), Payload: payload}
	if ttl > 0 {
		k.Expires = now.Unix() + int64(ttl/time.Second)
	}
	s.keys[h] = k
	return sec, k, nil
}

// Check reports whether the key with hash h is a live key of name, made under
// an Entry equal to current, and not expired at now. A key of another name
// with the same hash is no key. It changes nothing. The lookup is by hash:
// secrets are never compared.
func (s *Store) Check(name string, h Hash, current Entry, now time.Time) (Key, bool) {
	k, ok := s.keys[h]
	if !ok || k.Name != name || k.Entry != current || !k.live(now) {
		return Key{}, false
	}
	return k, true
}

// List returns the keys held for name, in ascending order of ID: at most
// MaxKeys. Keys that have expired stay listed until Prune (or a New that
// needs the room) removes them.
func (s *Store) List(name string) []Key {
	var out []Key
	for _, k := range s.keys {
		if k.Name == name {
			out = append(out, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Revoke ends the key of name with this ID. It reports whether there was one;
// a key of another name is never touched.
func (s *Store) Revoke(name, id string) bool {
	for h, k := range s.keys {
		if k.ID == id && k.Name == name {
			delete(s.keys, h)
			return true
		}
	}
	return false
}

// RevokeAll ends every key of name and returns how many it ended.
func (s *Store) RevokeAll(name string) int {
	n := 0
	for h, k := range s.keys {
		if k.Name == name {
			delete(s.keys, h)
			n++
		}
	}
	return n
}

// EndOthers ends every key whose name is absent from current or whose Entry
// is not current's entry for its name, and returns how many it ended.
func (s *Store) EndOthers(current map[string]Entry) (ended int) {
	for h, k := range s.keys {
		if c, ok := current[k.Name]; !ok || c != k.Entry {
			delete(s.keys, h)
			ended++
		}
	}
	return ended
}

// Prune removes every key that has expired at now and returns how many.
func (s *Store) Prune(now time.Time) int {
	n := 0
	for h, k := range s.keys {
		if !k.live(now) {
			delete(s.keys, h)
			n++
		}
	}
	return n
}

// Counts returns how many keys each name holds, expired ones not yet pruned
// included, so that after Prune it is the live count.
func (s *Store) Counts() map[string]int {
	out := map[string]int{}
	for _, k := range s.keys {
		out[k.Name]++
	}
	return out
}

// pruneName removes the keys of name that have expired at now.
func (s *Store) pruneName(name string, now time.Time) {
	for h, k := range s.keys {
		if k.Name == name && !k.live(now) {
			delete(s.keys, h)
		}
	}
}

func (s *Store) idUsed(id string) bool {
	for _, k := range s.keys {
		if k.ID == id {
			return true
		}
	}
	return false
}

func validName(s string) bool {
	n, err := names.Parse(s)
	return err == nil && n.String() == s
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

func hashOf(s string) Hash { return Hash(sha256.Sum256([]byte(s))) }

func readRandom(rand io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand, b); err != nil {
		return nil, ErrRandom
	}
	return b, nil
}

func isSecretByte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

func validSecret(s string) bool {
	if len(s) != SecretLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isSecretByte(s[i]) {
			return false
		}
	}
	return true
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Target splits a request-target, exactly as the client sent it, into the
// 43 characters that may be a key, the path that follows them, and the raw
// query. ok is false if the target does not have the form
// "/" + 43 characters of the base64url alphabet + path + optional "?" + query,
// where path is empty or begins with "/".
//
// Not a key target: anything not beginning with "/" (so the absolute form and
// "*"); a first segment that is not exactly 43 characters of A-Z a-z 0-9 - _
// (so any "%", and an empty first segment); a "#", a backslash or a byte
// outside 0x21 to 0x7E anywhere; a target longer than MaxTarget bytes.
//
// path is returned byte for byte, never decoded or cleaned: the caller
// compares it with the route's path as text, so "/K/%78", "/K//x" and
// "/K/./x" are returned with their path unchanged and simply fail that
// comparison later. rawQuery is everything after the first "?" (it may be
// empty); the caller does not read it.
func Target(requestURI string) (candidate, path, rawQuery string, ok bool) {
	if len(requestURI) > MaxTarget || len(requestURI) < 1+SecretLen || requestURI[0] != '/' {
		return "", "", "", false
	}
	for i := 0; i < len(requestURI); i++ {
		c := requestURI[i]
		if c < 0x21 || c > 0x7E || c == '#' || c == '\\' {
			return "", "", "", false
		}
	}
	candidate = requestURI[1 : 1+SecretLen]
	if !validSecret(candidate) {
		return "", "", "", false
	}
	rest := requestURI[1+SecretLen:]
	path, rawQuery, _ = strings.Cut(rest, "?")
	if path != "" && path[0] != '/' {
		return "", "", "", false
	}
	return candidate, path, rawQuery, true
}
