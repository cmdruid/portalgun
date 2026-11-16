// Package key holds the rules of keys as functions with no network, no disk
// and no clock: a key's secret, its identifier and its tagged hash, and how a
// request-target is split into the characters that may be a key and the
// rest. A key is the machine counterpart of a magic link (package link).
//
// A key is made on the admin's host (SPEC §6, "Proposed for phase N"): the
// admin calls NewSecret and NewID, shows the secret once, and lists the
// identifier and Hash.Text in the grant (grant.Key). Blue keeps nothing of
// its own for keys: it hashes what a request carries (HashOf) and looks the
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

// SecretLen is the length of a key: 32 random bytes in base64url without
// padding.
const SecretLen = 43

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
// SHA-256("portalgun/key\x00" ‖ the 43 characters).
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

// HashOf hashes a candidate taken from a request. It reports false, and
// returns no hash, unless text is exactly SecretLen characters of the
// base64url alphabet (A-Z a-z 0-9 - _).
func HashOf(text string) (Hash, bool) {
	if !validSecret(text) {
		return Hash{}, false
	}
	return hashOf(text), true
}

// ErrRandom: the source of random bytes failed.
var ErrRandom = errors.New("key: no random bytes")

// NewSecret reads 32 bytes from rand and returns them as a key.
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
