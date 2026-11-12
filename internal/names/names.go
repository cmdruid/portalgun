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

import "errors"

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
	panic("not implemented")
}

// FromHandshake turns the server name of a TLS handshake, exactly as the
// client sent it, into a Name. ASCII capitals are lowered, and only those: no
// other byte is changed or folded. The result is then held to the rules of
// Parse.
func FromHandshake(s string) (Name, error) {
	panic("not implemented")
}

// FromHost turns the host of an HTTP request (the Host header, or the
// authority in HTTP/2) into a Name. A trailing ":443" is removed; any other
// port, an empty port or a second colon is refused with ErrPort. The rest is
// treated as FromHandshake treats a server name.
func FromHost(s string) (Name, error) {
	panic("not implemented")
}

// Labels returns the name's labels, leftmost first.
func (n Name) Labels() []string {
	panic("not implemented")
}

// Below returns the labels of n that lie below zone, leftmost first, and
// true, if n is a name strictly under zone: "a.b.example.test" below
// "example.test" gives ["a", "b"]. It returns nil and false if n is the zone
// itself or is not under it. Labels are compared whole: "badexample.test" is
// not under "example.test".
func (n Name) Below(zone Name) ([]string, bool) {
	panic("not implemented")
}

// ValidLabel reports whether s is a single label in canonical form.
func ValidLabel(s string) bool {
	panic("not implemented")
}

// Reserved reports whether label may never be granted as a static name or
// used as a wildcard's label (SPEC §5: "tunnel is reserved").
func Reserved(label string) bool {
	panic("not implemented")
}
