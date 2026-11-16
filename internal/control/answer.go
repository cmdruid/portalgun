package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/cmdruid/portalgun/internal/grant"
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
	// Mode is ModeOpen, ModeLink, ModeKey or ModeLinkKey.
	Mode string `json:"mode"`
	// Port is the service's port, 1 to 65535; left out, and 0, when the
	// service is on a socket.
	Port int `json:"port,omitempty"`
	// Socket is the path of the service's socket; left out, and empty, when
	// the service is on a port. Exactly one of Port and Socket is set.
	Socket string `json:"socket,omitempty"`
	// Served is true if the service serves this name in this version.
	Served bool `json:"served"`
	// Certificate is CertificateValid or CertificateNone.
	Certificate string `json:"certificate"`
	// Expires is when a valid certificate expires, in seconds since 1970;
	// 0, and left out, for none.
	Expires int64 `json:"expires,omitempty"`
	// Unlisted is true for a name that is not listed to other accounts.
	// Optional: left out when false, and by an older daemon (L-27).
	Unlisted bool `json:"unlisted,omitempty"`
}

// Validate checks n: Tunnel is up or down; a grant has a serial number of
// at least 1 and signing and expiry times with the first before the
// second; Names is not nil and strictly ascending by name; each name is a
// valid name in its one spelling, Mode is open, link, key or link,key,
// exactly one of Port (1 to 65535) and Socket (grant.ValidSocketPath) is
// set, and Certificate is valid with an expiry time after 0, or none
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
		switch e.Mode {
		case ModeOpen, ModeLink, ModeKey, ModeLinkKey:
		default:
			return ErrAnswer
		}
		if (e.Port != 0) == (e.Socket != "") {
			return ErrAnswer
		}
		if e.Port < 0 || e.Port > 65535 || (e.Socket != "" && !grant.ValidSocketPath(e.Socket)) {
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

// The reasons a request is refused. The list is fixed.
const (
	ReasonNotUnderstood = "request not understood"
	ReasonTooLarge      = "request too large"
	ReasonNotAdmitted   = "caller not admitted"
	ReasonNoAnswer      = "no answer"
	// ReasonTooManyConns: the caller's account already has as many
	// callers served at once as it may.
	ReasonTooManyConns = "too many connections"
)

// Refusal is the answer to a request that is refused.
type Refusal struct {
	Refused string `json:"refused"`
}

func validReason(s string) bool {
	switch s {
	case ReasonNotUnderstood, ReasonTooLarge, ReasonNotAdmitted, ReasonNoAnswer,
		ReasonTooManyConns:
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
