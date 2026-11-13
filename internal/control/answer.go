package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// ErrAnswer is returned for an answer that is too large, or is not in the
// one spelling Marshal writes, or holds a value Marshal would refuse. It
// holds no part of the answer.
var ErrAnswer = errors.New("control: answer not in the accepted form")

// Tunnel states.
const (
	TunnelUp   = "up"
	TunnelDown = "down"
)

// Certificate states.
const (
	CertificateValid = "valid"
	CertificateNone  = "none"
)

// Names is the answer to the names request.
type Names struct {
	// Tunnel is TunnelUp or TunnelDown.
	Tunnel string `json:"tunnel"`
	// Grant is the grant in force, or nil if there is none.
	Grant *Grant `json:"grant"`
	// Names are the names of the grant in force, strictly ascending. Never
	// nil in a valid answer; written as [] when empty.
	Names []Name `json:"names"`
}

// Grant identifies the grant in force. Times are seconds since 1970.
type Grant struct {
	Serial  int64 `json:"serial"`
	Signed  int64 `json:"signed"`
	Expires int64 `json:"expires"`
}

// Name is one name of the grant in force.
type Name struct {
	Name string `json:"name"`
	// Mode is "open" or "link".
	Mode string `json:"mode"`
	// Port is the service's port, or 0 for a name with no port of its own.
	Port int `json:"port"`
	// Served is true if the service serves this name in this version.
	Served bool `json:"served"`
	// Certificate is CertificateValid or CertificateNone.
	Certificate string `json:"certificate"`
	// Expires is when a valid certificate expires, in seconds since 1970;
	// 0, and left out, for none.
	Expires int64 `json:"expires,omitempty"`
}

// Validate checks n: Tunnel is up or down; a grant has a serial number of
// at least 1 and signing and expiry times with the first before the
// second; Names is not nil and strictly ascending by name; each name is a
// valid name in its one spelling, Mode is open or link, Port is 0 to
// 65535, and Certificate is valid with an expiry time after 0, or none
// without one.
func (n *Names) Validate() error {
	if n == nil || (n.Tunnel != TunnelUp && n.Tunnel != TunnelDown) || n.Names == nil {
		return ErrAnswer
	}
	if g := n.Grant; g != nil {
		if g.Serial < 1 || g.Signed < 0 || g.Expires <= g.Signed {
			return ErrAnswer
		}
	}
	prev := ""
	for i, e := range n.Names {
		p, err := names.Parse(e.Name)
		if err != nil || p.String() != e.Name {
			return ErrAnswer
		}
		if i > 0 && e.Name <= prev {
			return ErrAnswer
		}
		prev = e.Name
		if (e.Mode != "open" && e.Mode != "link") || e.Port < 0 || e.Port > 65535 {
			return ErrAnswer
		}
		switch e.Certificate {
		case CertificateValid:
			if e.Expires <= 0 {
				return ErrAnswer
			}
		case CertificateNone:
			if e.Expires != 0 {
				return ErrAnswer
			}
		default:
			return ErrAnswer
		}
	}
	return nil
}

// Marshal validates n and returns it in its one spelling, at most
// MaxAnswer bytes.
func (n *Names) Marshal() ([]byte, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return marshal(n)
}

// ParseNames reads a names answer, accepting it only if it is at most
// MaxAnswer bytes, valid, and byte for byte what Marshal writes.
func ParseNames(b []byte) (*Names, error) {
	n := new(Names)
	if err := parseStrict(b, n); err != nil {
		return nil, err
	}
	again, err := n.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return n, nil
}

// LinkMade is the answer to the link-new request: the link's identifier,
// the link itself, and when it expires, in seconds since 1970.
type LinkMade struct {
	ID      string `json:"id"`
	Link    string `json:"link"`
	Expires int64  `json:"expires"`
}

// linkQuery is what stands between a link's name and its token.
const linkQuery = link.Path + "?t="

// LinkFor returns the link for name with token, as a link-new answer
// carries it: "https://" + name + "/.portalgun/link?t=" + token.
func LinkFor(name names.Name, token string) string {
	return "https://" + name.String() + linkQuery + token
}

// linkName returns the name a link is for, if the link is exactly
// "https://", a valid name in its one spelling, "/.portalgun/link?t=" and
// 43 characters of the base64url alphabet.
func linkName(s string) (names.Name, bool) {
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return names.Name{}, false
	}
	host, token, ok := strings.Cut(rest, linkQuery)
	if !ok {
		return names.Name{}, false
	}
	n, err := names.Parse(host)
	if err != nil || n.String() != host {
		return names.Name{}, false
	}
	if _, ok := link.TokenFromQuery("t=" + token); !ok {
		return names.Name{}, false
	}
	return n, true
}

// Validate checks m: the identifier is 32 lower-case hexadecimal digits,
// the link has the one form LinkFor writes, for a valid name, and the
// expiry is after 0.
func (m *LinkMade) Validate() error {
	if m == nil || !link.ID(m.ID).Valid() || m.Expires <= 0 {
		return ErrAnswer
	}
	if _, ok := linkName(m.Link); !ok {
		return ErrAnswer
	}
	return nil
}

// Marshal validates m and returns it in its one spelling.
func (m *LinkMade) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return marshal(m)
}

// ParseLinkMade reads the answer to a link-new request for name, accepting
// it only if it is at most MaxAnswer bytes, valid, byte for byte what
// Marshal writes, and its link is for name and no other. The caller treats
// the answer as hostile: a link for another name is refused.
func ParseLinkMade(b []byte, name names.Name) (*LinkMade, error) {
	m := new(LinkMade)
	if err := parseStrict(b, m); err != nil {
		return nil, err
	}
	again, err := m.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	if n, ok := linkName(m.Link); !ok || name.IsZero() || n != name {
		return nil, ErrAnswer
	}
	return m, nil
}

// The reasons a request is refused. The list is fixed.
const (
	ReasonNotUnderstood = "request not understood"
	ReasonTooLarge      = "request too large"
	ReasonNotAdmitted   = "caller not admitted"
	ReasonNoAnswer      = "no answer"
	// ReasonNotAllowed: the caller may not do this, for a reason it is not
	// entitled to know (SPEC §6: an account asking about a name it does
	// not own is told only that it may not).
	ReasonNotAllowed = "not allowed"
	// ReasonNotLinkName: the name is not a link name of the grant in
	// force. Told only to root and the service's own account.
	ReasonNotLinkName = "not a link name in force"
	// ReasonNotSaved: what was asked could not be saved, and so did not
	// happen.
	ReasonNotSaved = "could not be saved"
)

// Refusal is the answer to a request that is refused.
type Refusal struct {
	Refused string `json:"refused"`
}

func validReason(s string) bool {
	switch s {
	case ReasonNotUnderstood, ReasonTooLarge, ReasonNotAdmitted, ReasonNoAnswer,
		ReasonNotAllowed, ReasonNotLinkName, ReasonNotSaved:
		return true
	}
	return false
}

// Marshal returns r in its one spelling.
func (r *Refusal) Marshal() ([]byte, error) {
	if r == nil || !validReason(r.Refused) {
		return nil, ErrAnswer
	}
	return marshal(r)
}

// ParseRefusal reads a refusal, as ParseNames reads a names answer.
func ParseRefusal(b []byte) (*Refusal, error) {
	r := new(Refusal)
	if err := parseStrict(b, r); err != nil {
		return nil, err
	}
	again, err := r.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrAnswer
	}
	return r, nil
}

// refusalBytes is the answer for a fixed reason.
func refusalBytes(reason string) []byte {
	b, err := (&Refusal{Refused: reason}).Marshal()
	if err != nil {
		// Only a reason outside the fixed list fails, which this package
		// never passes.
		panic("control: refusal reason not in the list")
	}
	return b
}

func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, ErrAnswer
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > MaxAnswer {
		return nil, ErrAnswer
	}
	return out, nil
}

func parseStrict(b []byte, v any) error {
	if len(b) > MaxAnswer {
		return ErrAnswer
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrAnswer
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrAnswer
	}
	return nil
}
