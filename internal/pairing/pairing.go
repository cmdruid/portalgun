// Package pairing reads and writes the two strings an operator carries by
// hand when a blue is paired (SPEC §4 "Pairing", §9): the invite,
// from the admin host to the private machine, and the pairing string, back.
//
// The pairing string also carries two choices the machine made at setup:
// whether it allows ports (--allow-ports) and whether its host cannot
// enforce the network rules (--allow-unconfined, HostConfines false). The
// machine itself enforces both. The admin trusts them for nothing that
// matters to security: they only let it refuse a grant with a port early,
// and a machine that lies about them only loses ports or gets a grant it
// refuses (phase P, D-2).
//
// Neither is secret. Both must arrive intact, which this package cannot
// prove; it only refuses anything that is not spelled the one accepted way.
// Each is one line: a fixed word, a full stop, and the base64url of a JSON
// object that is byte for byte what Encode would write for the same content.
//
// The strings are typed or pasted by a person and may come from anywhere.
// Parsing has a size limit, never panics, and returns errors that contain no
// part of the input.
package pairing

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// Format is the format of the invite and of the account line.
const Format = 1

// PairFormat is the format of the pairing string. Format 1, which lacked the
// machine's two choices, is not read.
const PairFormat = 2

// MaxLength is the longest string accepted, in bytes.
const MaxLength = 2048

const (
	invitePrefix = "portalgun-invite."
	pairPrefix   = "portalgun-pair."
	// accountPrefix starts the line that carries a machine's second account.
	accountPrefix = "portalgun-account."
)

// The errors. None holds any part of the input.
var (
	// ErrSpelling is returned for a string that is too long, lacks its
	// prefix, or is not the one accepted spelling of its content.
	ErrSpelling = errors.New("pairing: not in the accepted spelling")
	// ErrFormat is returned for a string in a format this program does not
	// read.
	ErrFormat = errors.New("pairing: format not supported")
	// ErrInvalid is returned for a field that breaks its rule.
	ErrInvalid = errors.New("pairing: a field is not valid")
)

// Invite is what `portalgun red show` prints: where the tunnel is and whose
// signature to trust. It is the same for every blue of one red.
type Invite struct {
	Format   int    `json:"format"`
	Tunnel   string `json:"tunnel"`    // "tunnel.<zone>"
	AdminKey string `json:"admin_key"` // the admin's ECDSA P-256 key, as signed.PublicKey.String
}

// Pair is what `portal-blue setup` prints: the public halves the admin
// registers.
type Pair struct {
	Format int `json:"format"`
	// PortalKey is the machine's Ed25519 key, as signed.PublicKey.String.
	PortalKey string `json:"portal_key"`
	// CertificateKey is the fingerprint of the certificate key: the SHA-256
	// of its public half in SubjectPublicKeyInfo form, as base64url.
	CertificateKey string `json:"certificate_key"`
	// Authority is the certificate authority's own name for itself in CAA
	// records, such as "ca.example.test".
	Authority string `json:"authority"`
	// Account is the address of the machine's account with that authority,
	// which a CAA record names as accounturi.
	Account string `json:"account"`
	// AllowPorts is true when the machine was set up with --allow-ports, so
	// that it may serve a portal that leads to a port.
	AllowPorts bool `json:"allow_ports"`
	// HostConfines is false when the machine was set up with
	// --allow-unconfined: its host cannot enforce the network rules.
	HostConfines bool `json:"host_confines"`
}

// accountPattern is an https address made only of characters that may stand
// in a CAA record's parameter value (RFC 8659) without quoting: no space,
// semicolon, quote or backslash.
var accountPattern = regexp.MustCompile(`^https://[A-Za-z0-9._~:/?#@!$&'()*+,=%\[\]-]{1,500}$`)

// ValidAccount reports whether s is an account address as a Pair carries it:
// an https address of at most 508 bytes made of characters a CAA record takes
// unquoted.
func ValidAccount(s string) bool { return accountPattern.MatchString(s) }

// Validate checks i: Format is Format (ErrFormat); Tunnel is a name whose
// first label is "tunnel" with at least one more label; AdminKey is an ECDSA
// P-256 public key in its accepted form.
func (i *Invite) Validate() error {
	if i == nil {
		return ErrInvalid
	}
	if i.Format != Format {
		return ErrFormat
	}
	if _, ok := Zone(i.Tunnel); !ok {
		return ErrInvalid
	}
	if _, err := signed.ParsePublicKey(signed.ECDSAP256, i.AdminKey); err != nil {
		return ErrInvalid
	}
	return nil
}

// Encode validates i and returns the invite as one line, with no line break.
func (i *Invite) Encode() (string, error) {
	if err := i.Validate(); err != nil {
		return "", err
	}
	return encode(invitePrefix, i)
}

// ParseInvite reads an invite. Space around it, as a paste may carry, is
// dropped; nothing else is forgiven.
func ParseInvite(text string) (*Invite, error) {
	i := new(Invite)
	if err := parse(invitePrefix, text, i, func() (string, error) { return i.Encode() }); err != nil {
		return nil, err
	}
	return i, nil
}

// Validate checks p: Format is PairFormat (ErrFormat); PortalKey is an Ed25519
// public key in its accepted form; CertificateKey is the base64url of 32
// bytes; Authority is a valid name of at least two labels; Account is an
// https address of at most 508 bytes made of characters a CAA record takes
// unquoted.
func (p *Pair) Validate() error {
	if p == nil {
		return ErrInvalid
	}
	if p.Format != PairFormat {
		return ErrFormat
	}
	if _, err := signed.ParsePublicKey(signed.Ed25519, p.PortalKey); err != nil {
		return ErrInvalid
	}
	if fp, ok := signed.DecodeText(p.CertificateKey); !ok || len(fp) != 32 {
		return ErrInvalid
	}
	if a, err := names.Parse(p.Authority); err != nil || len(a.Labels()) < 2 {
		return ErrInvalid
	}
	if !accountPattern.MatchString(p.Account) {
		return ErrInvalid
	}
	return nil
}

// Encode validates p and returns the pairing string as one line, with no
// line break.
func (p *Pair) Encode() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	return encode(pairPrefix, p)
}

// ParsePair reads a pairing string, as ParseInvite reads an invite.
func ParsePair(text string) (*Pair, error) {
	p := new(Pair)
	if err := parse(pairPrefix, text, p, func() (string, error) { return p.Encode() }); err != nil {
		return nil, err
	}
	return p, nil
}

// WildcardAccount is the line that carries the machine's second ACME account
// from blue to the admin: the machine's key, the second authority's name in
// CAA records and the account's address there. It is neither secret nor
// proof of anything; the admin decides whether to use it, in the grant.
type WildcardAccount struct {
	// Format is Format. Encode writes Format when it is left 0.
	Format int `json:"format"`
	// PortalKey is the machine's Ed25519 key, as signed.PublicKey.String.
	PortalKey string `json:"portal_key"`
	// Authority is the second authority's name in CAA records.
	Authority string `json:"authority"`
	// Account is the address of the machine's account with that authority.
	Account string `json:"account"`
}

// Validate checks w as a Pair's fields are checked: Format is Format
// (ErrFormat); PortalKey is an Ed25519 public key in its accepted form;
// Authority is a valid name of at least two labels; Account is an account
// address (ValidAccount).
func (w *WildcardAccount) Validate() error {
	if w == nil {
		return ErrInvalid
	}
	if w.Format != Format {
		return ErrFormat
	}
	if _, err := signed.ParsePublicKey(signed.Ed25519, w.PortalKey); err != nil {
		return ErrInvalid
	}
	if a, err := names.Parse(w.Authority); err != nil || len(a.Labels()) < 2 {
		return ErrInvalid
	}
	if !ValidAccount(w.Account) {
		return ErrInvalid
	}
	return nil
}

// Encode validates w and returns the line, with no line break.
func (w WildcardAccount) Encode() (string, error) {
	if w.Format == 0 {
		w.Format = Format
	}
	if err := w.Validate(); err != nil {
		return "", err
	}
	return encode(accountPrefix, &w)
}

// ParseWildcardAccount reads the line, as ParsePair reads a pairing string.
func ParseWildcardAccount(line string) (WildcardAccount, error) {
	var w WildcardAccount
	if err := parse(accountPrefix, line, &w, func() (string, error) { return w.Encode() }); err != nil {
		return WildcardAccount{}, err
	}
	return w, nil
}

// Zone returns the zone of a tunnel address "tunnel.<zone>".
func Zone(tunnel string) (names.Name, bool) {
	n, err := names.Parse(tunnel)
	if err != nil {
		return names.Name{}, false
	}
	labels := n.Labels()
	if len(labels) < 2 || labels[0] != "tunnel" {
		return names.Name{}, false
	}
	z, err := names.Parse(strings.Join(labels[1:], "."))
	if err != nil {
		return names.Name{}, false
	}
	return z, true
}

func encode(prefix string, v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", ErrInvalid
	}
	out := prefix + signed.EncodeText(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	if len(out) > MaxLength {
		return "", ErrSpelling
	}
	return out, nil
}

// parse decodes text into v and accepts it only if again, which encodes v,
// gives the very same string.
func parse(prefix, text string, v any, again func() (string, error)) error {
	if len(text) > MaxLength+64 {
		return ErrSpelling
	}
	text = strings.TrimSpace(text)
	if len(text) > MaxLength || !strings.HasPrefix(text, prefix) {
		return ErrSpelling
	}
	raw, ok := signed.DecodeText(text[len(prefix):])
	if !ok {
		return ErrSpelling
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrSpelling
	}
	want, err := again()
	if err != nil {
		if errors.Is(err, ErrFormat) {
			return ErrFormat
		}
		if errors.Is(err, ErrInvalid) {
			return ErrInvalid
		}
		return ErrSpelling
	}
	if want != text {
		return ErrSpelling
	}
	return nil
}
