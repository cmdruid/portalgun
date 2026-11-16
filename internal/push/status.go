package push

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// StatusFormat is the format of the status document.
const StatusFormat = 1

// MaxStatus is the longest status document, in bytes.
const MaxStatus = 16_000_000

// MaxStatusPortals is the most machines a status document lists.
const MaxStatusPortals = 4096

// MaxDisplaced is the largest displaced count a document may state.
const MaxDisplaced = 1_000_000_000

// envelopeFixed is the fixed text of an envelope (see package signed) around
// its two base64url strings, with the length of a signature's text.
const envelopeFixed = len(`{"payload":"`) + len(`","signature":"`) + len(`"}`) + 86

// MaxReportEnvelope is the length of the largest envelope that holds a
// payload of grant.MaxReport bytes: the most a status document embeds for one
// machine.
const MaxReportEnvelope = envelopeFixed + grant.MaxReport/3*4 + (grant.MaxReport%3*4+2)/3

// reportKey is the text a document spends on a report besides the envelope.
const reportKey = len(`,"report":`)

// Status is red's status document: red's notes about every machine in the file
// in force, as JSON in its one accepted spelling:
//
//	{"format":1,"time":<n>,"portals":[{"portal_key":"<key>","connected":true,
//	 "last_connected":<n>,"displaced":0,"report":<envelope>},...]}
//
// (on one line) with those fields in that order and no other bytes. Nothing
// in it is signed except the embedded reports, and red cannot alter those; the
// admin opens each with the machine's key, which red does not choose (SPEC §9).
// Everything else is what red says, to be believed only as far as red is.
type Status struct {
	// Format is the format of this document, always StatusFormat.
	Format int `json:"format"`
	// Time is red's clock when the document was made, in seconds since 1970,
	// at least 1.
	Time int64 `json:"time"`
	// Machines is never nil: one entry for each machine in red's file, in
	// ascending order of PortalKey, no key twice, at most MaxStatusPortals.
	Portals []PortalStatus `json:"portals"`
}

// PortalStatus is red's notes about one machine.
type PortalStatus struct {
	// PortalKey is the machine's Ed25519 public key, in its accepted form.
	PortalKey string `json:"portal_key"`
	// Connected says whether the machine's tunnel is up.
	Connected bool `json:"connected"`
	// LastConnected is when the tunnel was last up, in seconds since 1970; 0
	// if red has never seen it. At least 1 if Connected.
	LastConnected int64 `json:"last_connected"`
	// Displaced counts how many times a second tunnel from the same key has
	// replaced a tunnel of this machine since red started, 0 to MaxDisplaced.
	Displaced int `json:"displaced"`
	// Report is the newest report's envelope exactly as the machine sent it,
	// embedded as a JSON object; empty if red has none. This package does not
	// open it.
	Report json.RawMessage `json:"report,omitempty"`
}

// Validate checks s against the rules written on its fields (ErrFormat for
// the format, ErrInvalid for any other rule broken).
func (s *Status) Validate() error {
	if s.Format != StatusFormat {
		return ErrFormat
	}
	if s.Time < 1 || s.Portals == nil || len(s.Portals) > MaxStatusPortals {
		return ErrInvalid
	}
	prev := ""
	for i := range s.Portals {
		p := &s.Portals[i]
		key, err := signed.ParsePublicKey(signed.Ed25519, p.PortalKey)
		if err != nil || key.String() != p.PortalKey {
			return ErrInvalid
		}
		if i > 0 && p.PortalKey <= prev {
			return ErrInvalid
		}
		prev = p.PortalKey
		if p.LastConnected < 0 || p.Connected && p.LastConnected < 1 {
			return ErrInvalid
		}
		if p.Displaced < 0 || p.Displaced > MaxDisplaced {
			return ErrInvalid
		}
		if len(p.Report) > 0 && !validEnvelopeObject(p.Report) {
			return ErrInvalid
		}
	}
	return nil
}

// validEnvelopeObject checks that b is a JSON object of at most
// MaxReportEnvelope bytes. It does not open the envelope.
func validEnvelopeObject(b []byte) bool {
	return len(b) >= 2 && len(b) <= MaxReportEnvelope && b[0] == '{' && b[len(b)-1] == '}' && json.Valid(b)
}

// Marshal validates s and returns it in its one accepted spelling. It
// returns ErrSize if that would exceed MaxStatus.
func (s *Status) Marshal() ([]byte, error) {
	b, err := s.marshal()
	if err != nil {
		return nil, err
	}
	if len(b) > MaxStatus {
		return nil, ErrSize
	}
	return b, nil
}

// marshal is Marshal without the limit.
func (s *Status) marshal() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, ErrInvalid
	}
	return b, nil
}

// ParseStatus reads a status document that came from red, which the admin
// does not trust. It returns ErrSize for more than MaxStatus bytes (judged
// before anything is decoded), ErrSpelling for bytes that are not JSON for a
// Status with no unknown field or that are not byte for byte what Marshal
// writes, and what Validate returns for a document that breaks a rule. It
// does not open the embedded reports. Errors hold no part of the input;
// ParseStatus never panics.
func ParseStatus(b []byte) (*Status, error) {
	if len(b) > MaxStatus {
		return nil, ErrSize
	}
	var s Status
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, ErrSpelling
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrSpelling
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	again, err := s.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrSpelling
	}
	return &s, nil
}

// FitStatus returns s's document. If it would exceed MaxStatus it leaves out
// reports, largest first, until it fits; a machine whose report is left out is
// listed with none. s is not changed. It returns Marshal's errors other than
// ErrSize, and ErrSize only if the document does not fit even with no report.
func FitStatus(s *Status) ([]byte, error) {
	b, err := s.marshal()
	if err != nil {
		return nil, err
	}
	if len(b) <= MaxStatus {
		return b, nil
	}
	c := *s
	c.Portals = slices.Clone(s.Portals)
	order := make([]int, len(c.Portals))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return len(c.Portals[b].Report) - len(c.Portals[a].Report) })
	size := len(b)
	for _, i := range order {
		if size <= MaxStatus || len(c.Portals[i].Report) == 0 {
			break
		}
		size -= len(c.Portals[i].Report) + reportKey
		c.Portals[i].Report = nil
	}
	return c.Marshal()
}
