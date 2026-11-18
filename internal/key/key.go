// Package key holds the rules of keys as functions with no network, no disk
// and no clock: what a key is, its identifier and its tagged hash, and how a
// bearer token is read from a request's Authorization header. A key is the
// machine counterpart of a magic link (package link).
//
// A key is any string of MinKeyLen to MaxKeyLen bytes, each from 0x21 to
// 0x7E (SPEC §6, "Proposed for phase O", O-3, O-12): portalgun has no
// opinion on its form. The admin either makes one (NewSecret) or is given
// one an application made, and lists its identifier (NewID) and Hash.Text in
// the grant (grant.Key). Blue keeps nothing of its own for keys: it reads the
// bearer token a request carries (Bearer), hashes it (HashOf) and looks the
// hash up among the keys the grant in force lists.
//
// Nothing here logs. A Secret is a secret: its errors and its methods never
// print one but Reveal.
package key

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"github.com/cmdruid/portalgun/internal/signed"
)

// SecretLen is the length of a key NewSecret makes: 32 random bytes in
// base64url without padding.
const SecretLen = 43

// MinKeyLen and MaxKeyLen are the fewest and the most bytes of a key
// (ValidKey).
const (
	MinKeyLen = 32
	MaxKeyLen = 512
)

// MaxTarget is the most bytes of a request-target that may be a key target.
const MaxTarget = 8192

// hashTag is what a key's characters are hashed after, so that a key's hash
// is never a link token's (SPEC §6, "Proposed for phase N", N-7).
const hashTag = "portalgun/key\x00"

// Secret is a key as it is given to its holder: SecretLen characters of the
// base64url alphabet. It is compared as text, by its hash, and never decoded.
type Secret struct{ s string }

// Reveal returns the secret's characters, for the one place that prints a new
// key. There is deliberately no String method.
func (t Secret) Reveal() string { return t.s }

// Hash is the tagged SHA-256 hash of a key's characters:
// SHA-256("portalgun/key\x00" ‖ the key's bytes).
type Hash [32]byte

// Hash returns the secret's hash.
func (t Secret) Hash() Hash { return hashOf(t.s) }

// Text is the hash as a grant lists it (grant.Key's Hash): base64url without
// padding.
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

// HashOf hashes a key, whether taken from a request or given to the admin.
// It reports false, and returns no hash, unless ValidKey(text).
func HashOf(text string) (Hash, bool) {
	if !ValidKey(text) {
		return Hash{}, false
	}
	return hashOf(text), true
}

// ValidKey reports whether text may be a key (O-3, O-12): MinKeyLen to
// MaxKeyLen bytes, each from 0x21 to 0x7E, so no space, no control byte and
// nothing outside ASCII.
func ValidKey(text string) bool {
	if len(text) < MinKeyLen || len(text) > MaxKeyLen {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x21 || text[i] > 0x7E {
			return false
		}
	}
	return true
}

// bearerScheme is the one scheme whose token is a key, in lower case.
const bearerScheme = "bearer"

// Bearer reads a key from the values of a request's Authorization header,
// one for each line of it, as the request carried them (SPEC §6, "Proposed
// for phase O", O-3). It is ok only if there is exactly one value and that
// value is the scheme "Bearer" in any letter case, then one or more spaces
// (0x20, and only that: a tab is refused, as RFC 7235 puts 1*SP there),
// then a token for which ValidKey holds, and nothing after. Anything else
// (no header, two lines, another scheme, a token out of bounds or followed
// by anything) is no key: it returns "" and false. It never logs.
func Bearer(values []string) (token string, ok bool) {
	if len(values) != 1 {
		return "", false
	}
	v := values[0]
	n := len(bearerScheme)
	if len(v) <= n || !asciiFold(v[:n], bearerScheme) || v[n] != ' ' {
		return "", false
	}
	token = strings.TrimLeft(v[n:], " ")
	if !ValidKey(token) {
		return "", false
	}
	return token, true
}

// asciiFold reports whether s is lower, a lower-case ASCII word, in any
// letter case of ASCII alone: no Unicode folding.
func asciiFold(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// ErrRandom: the source of random bytes failed.
var ErrRandom = errors.New("key: no random bytes")

// NewSecret reads 32 bytes from rand and returns them as a key: SecretLen
// characters of the base64url alphabet, for which ValidKey holds.
func NewSecret(rand io.Reader) (Secret, error) {
	b, err := readRandom(rand, 32)
	if err != nil {
		return Secret{}, err
	}
	return Secret{s: base64.RawURLEncoding.EncodeToString(b)}, nil
}

// NewID reads 16 bytes from rand and returns them as a key's identifier: 32
// lower-case hexadecimal digits. It is what the service is told with each
// request (X-Portalgun-Key), and is not secret.
func NewID(rand io.Reader) (string, error) {
	b, err := readRandom(rand, 16)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func hashOf(s string) Hash { return Hash(sha256.Sum256([]byte(hashTag + s))) }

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
