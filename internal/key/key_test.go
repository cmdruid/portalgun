package key

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
)

func newRand() io.Reader { return mrand.NewChaCha8([32]byte{1}) }

// Proves SPEC §6 ("Proposed for phase N"): a key is 32 random bytes written
// as 43 base64url characters, with an identifier of 16 random bytes in
// lower-case hex, and no String method.
func TestSecret(t *testing.T) {
	r := newRand()
	sec, err := NewSecret(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(sec.Reveal()) != SecretLen || !validSecret(sec.Reveal()) {
		t.Fatalf("secret %q", sec.Reveal())
	}
	id, err := NewID(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Fatalf("id %q", id)
	}
	if h, ok := HashOf(sec.Reveal()); !ok || h != sec.Hash() {
		t.Fatal("HashOf differs from Hash")
	}
	if _, isStr := any(sec).(fmt.Stringer); isStr {
		t.Fatal("Secret has a String method")
	}
	other, _ := NewSecret(r)
	if other.Reveal() == sec.Reveal() {
		t.Fatal("two secrets alike")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a key's hash is SHA-256 of
// "portalgun/key", a zero byte and the 43 characters, so that it is never
// the plain hash nor a link token's.
func TestHashTagged(t *testing.T) {
	sec, err := NewSecret(newRand())
	if err != nil {
		t.Fatal(err)
	}
	s := sec.Reveal()
	want := sha256.Sum256([]byte("portalgun/key\x00" + s))
	if sec.Hash() != Hash(want) {
		t.Fatal("hash is not tagged with portalgun/key")
	}
	if sec.Hash() == Hash(sha256.Sum256([]byte(s))) {
		t.Fatal("hash is the untagged hash")
	}
	if sec.Hash() == Hash(sha256.Sum256([]byte("portalgun/link\x00"+s))) {
		t.Fatal("hash is a link token's")
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a hash is listed in a grant as
// base64url of 32 bytes, and read back only in that one spelling.
func TestHashText(t *testing.T) {
	sec, _ := NewSecret(newRand())
	h := sec.Hash()
	text := h.Text()
	if len(text) != 43 {
		t.Fatalf("text %q", text)
	}
	if back, ok := ParseHash(text); !ok || back != h {
		t.Fatal("ParseHash does not read Text back")
	}
	for _, bad := range []string{"", text + "=", text[:42], text + "A", strings.Repeat("a", 64), text[:42] + "!"} {
		if _, ok := ParseHash(bad); ok {
			t.Errorf("ParseHash(%q) accepted", bad)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): a candidate is a key only if it is
// exactly 43 characters of the base64url alphabet.
func TestHashOfRefusals(t *testing.T) {
	ok43 := strings.Repeat("a", SecretLen)
	for _, c := range []struct {
		name, in string
		ok       bool
	}{
		{"43", ok43, true},
		{"alphabet", strings.Repeat("-_Az09", 7) + "a", true},
		{"42", ok43[1:], false},
		{"44", ok43 + "a", false},
		{"empty", "", false},
		{"padding", ok43[1:] + "=", false},
		{"plus", ok43[1:] + "+", false},
		{"slash", ok43[1:] + "/", false},
		{"percent", ok43[1:] + "%", false},
		{"nul", ok43[1:] + "\x00", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, ok := HashOf(c.in); ok != c.ok {
				t.Fatalf("HashOf(%q) = %v", c.in, ok)
			}
		})
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a source of random bytes that
// fails makes no key and no identifier.
func TestRandomFails(t *testing.T) {
	if _, err := NewSecret(iotest.ErrReader(errors.New("x"))); !errors.Is(err, ErrRandom) {
		t.Fatalf("NewSecret: %v", err)
	}
	if _, err := NewID(strings.NewReader("short")); !errors.Is(err, ErrRandom) {
		t.Fatalf("NewID: %v", err)
	}
}
