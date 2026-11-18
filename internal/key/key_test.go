package key

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"strings"
	"testing"
	"testing/iotest"
)

func newRand() io.Reader { return mrand.NewChaCha8([32]byte{1}) }

// Proves SPEC §6 ("Proposed for phase O"): a key portalgun makes is 256
// random bits written as 43 base64url characters, which ValidKey takes (O-13),
// with an identifier of 16 random bytes in lower-case hex, and no String
// method.
func TestSecret(t *testing.T) {
	r := newRand()
	sec, err := NewSecret(r)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := base64.RawURLEncoding.DecodeString(sec.Reveal()); err != nil || len(b) != 32 || len(sec.Reveal()) != 43 || !ValidKey(sec.Reveal()) {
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

// Proves SPEC §6 ("Proposed for phase O"): a key's hash is SHA-256 of
// "portalgun/key", a zero byte and the key's bytes, so that it is never
// the plain hash nor a link token's (O-1: the hash stays plain), whatever
// the key's form.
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
	app := strings.Repeat("~!", 100) + "sk_live.app-issued/token=="
	h, ok := HashOf(app)
	if !ok || h != Hash(sha256.Sum256([]byte("portalgun/key\x00"+app))) {
		t.Fatal("an application's key is not hashed with the tag")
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

// validKeyRows are the rows of TestValidKey.
func validKeyRows() []struct {
	name, in string
	ok       bool
} {
	a := func(n int) string { return strings.Repeat("a", n) }
	return []struct {
		name, in string
		ok       bool
	}{
		// Proves SPEC §6 ("Proposed for phase O"): a key is at least 32 bytes.
		{"31 bytes", a(31), false},
		{"32 bytes", a(32), true},
		{"43 bytes", a(43), true},
		// Proves SPEC §6 ("Proposed for phase O"): a key is at most 512 bytes.
		{"512 bytes", a(512), true},
		{"513 bytes", a(513), false},
		{"empty", "", false},
		// Proves SPEC §6 ("Proposed for phase O"): a key is any bytes from 0x21 to 0x7E, of any form.
		{"every visible byte", func() string {
			var b strings.Builder
			for c := byte(0x21); c <= 0x7E; c++ {
				b.WriteByte(c)
			}
			return b.String()
		}(), true},
		{"base64 with padding", a(40) + "+/==", true},
		{"dots and colons", "app:" + a(30) + ".x", true},
		// Proves SPEC §6 ("Proposed for phase O"): a key has no space.
		{"space", a(20) + " " + a(20), false},
		{"leading space", " " + a(40), false},
		{"trailing space", a(40) + " ", false},
		// Proves SPEC §6 ("Proposed for phase O"): a key has no control byte, no DEL and nothing outside ASCII.
		{"tab", a(20) + "\t" + a(20), false},
		{"nul", a(40) + "\x00", false},
		{"newline", a(40) + "\n", false},
		{"carriage return", a(40) + "\r", false},
		{"del", a(40) + "\x7f", false},
		{"non-ASCII", a(40) + "é", false},
		{"byte 0x80", a(40) + "\x80", false},
		{"byte 0xff", a(40) + "\xff", false},
	}
}

// TestValidKey is the table of ValidKey (SPEC §6, "Proposed for phase O",
// O-3, O-12), and HashOf hashes exactly what ValidKey takes.
func TestValidKey(t *testing.T) {
	for _, c := range validKeyRows() {
		t.Run(c.name, func(t *testing.T) {
			if got := ValidKey(c.in); got != c.ok {
				t.Fatalf("ValidKey(%.60q) = %v", c.in, got)
			}
			h, ok := HashOf(c.in)
			if ok != c.ok || !ok && h != (Hash{}) {
				t.Fatalf("HashOf(%.60q) = %v", c.in, ok)
			}
			// Proves SPEC §6 ("Proposed for phase O"): the hash of a key's bytes is the hash of its text, and the same keys are valid.
			hb, okb := HashOfBytes([]byte(c.in))
			if okb != ok || hb != h || ValidKeyBytes([]byte(c.in)) != c.ok {
				t.Fatalf("HashOfBytes(%.60q) = %v", c.in, okb)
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
