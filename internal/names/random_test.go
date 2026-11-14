package names

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

type failingReader struct{ n int }

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("broken")
	}
	k := min(f.n, len(p))
	f.n -= k
	return k, nil
}

// Proves SPEC §8: a random label is of the length asked for, in lower-case
// letters and the digits 2 to 7.
func TestRandomLabel(t *testing.T) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	rows := []struct {
		name string
		n    int
		in   []byte
		want string
	}{
		{"sixteen", 16, all[:16], "abcdefghijklmnop"},
		{"twenty-six", 26, all[:26], "abcdefghijklmnopqrstuvwxyz"},
		{"top of the alphabet", 4, []byte{26, 27, 31, 32}, "237a"},
		{"one", 1, []byte{0xff}, "7"},
		{"longest label", MaxLabel, all[:MaxLabel], ""},
	}
	for _, r := range rows {
		got, err := RandomLabel(bytes.NewReader(r.in), r.n)
		if err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		if len(got) != r.n || !IsRandomLabel(got, r.n) || !ValidLabel(got) {
			t.Fatalf("%s: got %q", r.name, got)
		}
		if r.want != "" && got != r.want {
			t.Fatalf("%s: got %q want %q", r.name, got, r.want)
		}
	}
}

// Proves SPEC §8: two random labels from different bytes differ.
func TestRandomLabelDiffers(t *testing.T) {
	a, _ := RandomLabel(bytes.NewReader(bytes.Repeat([]byte{1}, 16)), 16)
	b, _ := RandomLabel(bytes.NewReader(bytes.Repeat([]byte{2}, 16)), 16)
	if a == b {
		t.Fatal("two readers gave one label")
	}
}

// Proves SPEC §8: a reader that fails, or gives too little, is an error and
// no label comes with it.
func TestRandomLabelReaderFails(t *testing.T) {
	for _, r := range []struct {
		name string
		n    int
	}{{"fails at once", 0}, {"short", 5}} {
		got, err := RandomLabel(&failingReader{n: r.n}, 16)
		if err == nil || got != "" {
			t.Fatalf("%s: got %q, %v", r.name, got, err)
		}
	}
}

// Proves SPEC §8: a length outside 1 to 63 is refused.
func TestRandomLabelLength(t *testing.T) {
	for _, n := range []int{-1, 0, MaxLabel + 1} {
		if _, err := RandomLabel(bytes.NewReader(make([]byte, 100)), n); !errors.Is(err, ErrRandomLength) {
			t.Fatalf("length %d: %v", n, err)
		}
	}
}

// Proves SPEC §8: a random label is exactly its length of lower-case letters
// and the digits 2 to 7.
func TestIsRandomLabel(t *testing.T) {
	rows := []struct {
		name string
		s    string
		n    int
		want bool
	}{
		{"sixteen", strings.Repeat("a", 16), 16, true},
		{"digits 2 to 7", "234567" + strings.Repeat("z", 10), 16, true},
		{"fifteen", strings.Repeat("a", 15), 16, false},
		{"seventeen", strings.Repeat("a", 17), 16, false},
		{"capital", "A" + strings.Repeat("a", 15), 16, false},
		{"digit 1", "1" + strings.Repeat("a", 15), 16, false},
		{"digit 8", "8" + strings.Repeat("a", 15), 16, false},
		{"digit 0", "0" + strings.Repeat("a", 15), 16, false},
		{"hyphen", "-" + strings.Repeat("a", 15), 16, false},
		{"dot", "." + strings.Repeat("a", 15), 16, false},
		{"zero length", "", 0, false},
	}
	for _, r := range rows {
		if got := IsRandomLabel(r.s, r.n); got != r.want {
			t.Errorf("%s: got %v", r.name, got)
		}
	}
}
