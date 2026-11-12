package signed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

// Proves SPEC §10: base64url has one spelling; a line break inside it is refused.
func TestLineBreakInsideBase64IsRefused(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := Ed25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Seal(Report, []byte("a payload long enough to split"), s)
	if err != nil {
		t.Fatal(err)
	}
	for _, br := range []string{"\n", "\r", "\r\n"} {
		for _, at := range []int{len(envHead) + 4, len(env) - len(envTail) - 4} {
			bad := append(append(append([]byte{}, env[:at]...), br...), env[at:]...)
			if _, err := Open(Report, bad, s.Public(), 1<<20); err == nil {
				t.Errorf("an envelope with %q inserted at %d opened", br, at)
			}
		}
		text := s.Public().String()
		if k, err := ParsePublicKey(Ed25519, text[:5]+br+text[5:]); err == nil {
			t.Errorf("a key with %q inside parsed; equal to the clean key: %v", br, k == s.Public())
		}
	}
	if !bytes.Contains(env, []byte(envMid)) {
		t.Fatal("unexpected envelope")
	}
}
