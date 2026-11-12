// Package names decides what counts as a name (SPEC §5, "what counts as a
// name") and how a name relates to a zone.
//
// A name is ASCII letters, digits, hyphens and dots, at most 253 bytes. Each
// label is 1 to 63 bytes, does not begin or end with a hyphen, and does not
// have hyphens as both its third and fourth bytes. In canonical form every
// letter is lower case.
//
// Everything here is a pure function: no network, no disk, no clock. Inputs
// may be hostile bytes from the internet. No error returned by this package
// contains any part of its input.
package names

import (
	"errors"
	"strings"
)

const (
	// MaxLen is the longest name, in bytes.
	MaxLen = 253
	// MaxLabel is the longest label, in bytes.
	MaxLabel = 63
)

// Name is a name in canonical form. The only ways to obtain one are Parse,
// FromHandshake and FromHost, so a Name is always valid.
type Name struct{ s string }

// String returns the name's text.
func (n Name) String() string { return n.s }

// IsZero reports whether n is the zero Name, which no function returns
// without an error.
func (n Name) IsZero() bool { return n.s == "" }

// The reasons a name is refused. Each refusal wraps exactly one of them, so
// callers test with errors.Is. Their texts are fixed and safe to log.
var (
	ErrEmpty       = errors.New("names: empty name")
	ErrTooLong     = errors.New("names: name longer than 253 bytes")
	ErrCharacter   = errors.New("names: character other than a letter, digit, hyphen or dot")
	ErrCapital     = errors.New("names: capital letter in a name that must be lower case")
	ErrEmptyLabel  = errors.New("names: empty label")
	ErrLabelLength = errors.New("names: label longer than 63 bytes")
	ErrHyphen      = errors.New("names: label begins or ends with a hyphen")
	ErrEncoded     = errors.New("names: label with hyphens in its third and fourth places")
	ErrPort        = errors.New("names: host carries a port other than 443")
)

// Parse checks a name that must already be in canonical form: one typed to a
// command, or carried in a grant, a report or a request. It lowers nothing; a
// capital letter is refused with ErrCapital.
func Parse(s string) (Name, error) {
	if s == "" {
		return Name{}, ErrEmpty
	}
	if len(s) > MaxLen {
		return Name{}, ErrTooLong
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.':
		case c >= 'A' && c <= 'Z':
			return Name{}, ErrCapital
		default:
			return Name{}, ErrCharacter
		}
	}
	start := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' {
			continue
		}
		if err := checkLabel(s[start:i]); err != nil {
			return Name{}, err
		}
		start = i + 1
	}
	return Name{s: s}, nil
}

// FromHandshake turns the server name of a TLS handshake, exactly as the
// client sent it, into a Name. ASCII capitals are lowered, and only those: no
// other byte is changed or folded. The result is then held to the rules of
// Parse.
func FromHandshake(s string) (Name, error) {
	if len(s) > MaxLen {
		return Name{}, ErrTooLong
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return Parse(string(b))
}

// FromHost turns the host of an HTTP request (the Host header, or the
// authority in HTTP/2) into a Name. A trailing ":443" is removed; any other
// port, an empty port or a second colon is refused with ErrPort. The rest is
// treated as FromHandshake treats a server name.
func FromHost(s string) (Name, error) {
	switch strings.Count(s, ":") {
	case 0:
	case 1:
		if !strings.HasSuffix(s, ":443") {
			return Name{}, ErrPort
		}
		s = strings.TrimSuffix(s, ":443")
	default:
		return Name{}, ErrPort
	}
	return FromHandshake(s)
}

// Labels returns the name's labels, leftmost first.
func (n Name) Labels() []string {
	if n.s == "" {
		return nil
	}
	return strings.Split(n.s, ".")
}

// Below returns the labels of n that lie below zone, leftmost first, and
// true, if n is a name strictly under zone: "a.b.example.test" below
// "example.test" gives ["a", "b"]. It returns nil and false if n is the zone
// itself or is not under it. Labels are compared whole: "badexample.test" is
// not under "example.test".
func (n Name) Below(zone Name) ([]string, bool) {
	if zone.s == "" || len(n.s) <= len(zone.s)+1 || !strings.HasSuffix(n.s, "."+zone.s) {
		return nil, false
	}
	return strings.Split(n.s[:len(n.s)-len(zone.s)-1], "."), true
}

// ValidLabel reports whether s is a single label in canonical form.
func ValidLabel(s string) bool {
	if strings.IndexByte(s, '.') >= 0 {
		return false
	}
	_, err := Parse(s)
	return err == nil
}

// Reserved reports whether label may never be granted as a static name or
// used as a wildcard's label (SPEC §5: "tunnel is reserved").
func Reserved(label string) bool {
	return label == "tunnel"
}

// checkLabel applies the per-label rules of Parse to one label.
func checkLabel(l string) error {
	switch {
	case l == "":
		return ErrEmptyLabel
	case len(l) > MaxLabel:
		return ErrLabelLength
	case l[0] == '-' || l[len(l)-1] == '-':
		return ErrHyphen
	case len(l) >= 4 && l[2] == '-' && l[3] == '-':
		return ErrEncoded
	}
	return nil
}
