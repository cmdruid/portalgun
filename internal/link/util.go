package link

import (
	"crypto/sha256"
	"io"
	"time"
)

// sessionRec is a session with what Lookup needs of its link, which may be
// gone: the idle timeout.
type sessionRec struct {
	Session
	Idle time.Duration
}

func (r sessionRec) live(now time.Time) bool {
	return now.Before(r.Expires) && now.Sub(r.Last) < r.Idle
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

// validSecret reports whether s is SecretLen base64url characters.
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

func (s *Store) linkIDUsed(id ID) bool {
	for _, l := range s.links {
		if l.ID == id {
			return true
		}
	}
	return false
}

func (s *Store) sessionIDUsed(id ID) bool {
	for _, r := range s.sessions {
		if r.ID == id {
			return true
		}
	}
	return false
}
