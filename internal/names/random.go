package names

import (
	"errors"
	"io"
)

// randomAlphabet is the alphabet of a random label: the lower-case letters
// and the digits 2 to 7. It has 32 symbols, so each random byte, taken
// modulo 32, picks one with no bias.
const randomAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

// Lengths of the random labels callers make (SPEC §8, names under a
// wildcard).
const (
	// RandomNameLen is the length of a random name's label: eighty bits.
	RandomNameLen = 16
	// DoorNameLen is the length of a door name's label: 130 bits.
	DoorNameLen = 26
)

// ErrRandomLength: the length asked for is not from 1 to MaxLabel.
var ErrRandomLength = errors.New("names: random label length out of range")

// RandomLabel reads n bytes from r and returns a label of n characters of
// lower-case letters and the digits 2 to 7. n is from 1 to MaxLabel. The
// error is r's, or ErrRandomLength; a short read is an error and no part of
// what was read is returned.
func RandomLabel(r io.Reader, n int) (string, error) {
	if n < 1 || n > MaxLabel {
		return "", ErrRandomLength
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return "", err
	}
	for i, c := range b {
		b[i] = randomAlphabet[c&31]
	}
	return string(b), nil
}

// IsRandomLabel reports whether s is exactly n characters of the alphabet
// RandomLabel writes.
func IsRandomLabel(s string, n int) bool {
	if len(s) != n || n < 1 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}
