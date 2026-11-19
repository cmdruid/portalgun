package grant

import (
	"crypto/sha256"

	"github.com/cmdruid/portalgun/internal/signed"
)

// Report is the payload of a blue's report: a snapshot of the whole of
// its state (SPEC §4; "Proposed for phase N", N-10 to N-13). The admin reads
// it as hostile input. Nothing in it names an account, a uid or an owner.
type Report struct {
	Format       int    `json:"format"`
	PortalKey    string `json:"portal_key"`    // the machine's Ed25519 key
	Time         int64  `json:"time"`          // the machine's clock, seconds since 1970
	StateCreated int64  `json:"state_created"` // when its state was created

	// Grant and Statement say what the machine holds; nil if it holds none.
	Grant     *Held `json:"grant,omitempty"`
	Statement *Held `json:"statement,omitempty"`

	Certificates []Certificate `json:"certificates"` // never nil; ascending by Name, then Wildcard false before true
	LastRefusal  *Refusal      `json:"last_refusal,omitempty"`
	// Links has a row for each link the grant in force lists, ascending by
	// ID; never nil (SPEC §6, "Proposed for phase N").
	Links []LinkUse `json:"links"`
	// LinksFrom is the serial below which blue refuses links, because its
	// record of links was lost: a link first listed by an earlier grant is
	// refused. 0, and absent, for none.
	LinksFrom int64  `json:"links_from,omitempty"`
	Counts    Counts `json:"counts"`

	// Served lists each name blue serves from the grant in force, with where
	// it leads; never nil; ascending by Name.
	Served []Served `json:"served"`

	// Network is NetworkUnconfined when blue knows that its unit does not
	// confine the network ("Proposed for phase P", D-14): in this version,
	// for a machine set up with --allow-unconfined; with stage (iii), when
	// its start-up probe finds so. Absent otherwise, which says nothing was
	// measured: no version yet tests the network's confinement.
	Network string `json:"network,omitempty"`
}

// NetworkUnconfined is the one word a report's Network may hold: the unit
// blue runs in does not confine the network (D-14).
const NetworkUnconfined = "unconfined"

// MaxServed is the most entries a report's Served may hold: one for every
// entry a grant may hold, a wildcard portal's included.
const MaxServed = MaxNames

// MaxCertificates is the most entries a report's Certificates may hold. Each
// entry of a grant needs at most one certificate of its own: a static name
// its name's, a wildcard portal its "*.<label>.<zone>" ("Proposed for phase
// P", P-C9), a fixed name none (it is served under the machine's wildcard).
// Wildcard portals count in MaxNames, so they add no certificate beyond
// MaxNames; the machine's wildcard adds one. Hence MaxNames + 1, unchanged
// by format 5.
const MaxCertificates = MaxNames + 1

// Served is a name blue serves, where it leads (exactly one of Port and
// Socket, as the grant's entry has it) and what blue last found of the way
// there. For a wildcard portal ("Proposed for phase P", P-C12) Name is the
// entry's "<label>.<zone>" and Wildcard is true: blue serves every name one
// label under it.
type Served struct {
	Name     string `json:"name"`
	Wildcard bool   `json:"wildcard,omitempty"`
	Port     int    `json:"port,omitempty"`   // the service's port on 127.0.0.1
	Socket   string `json:"socket,omitempty"` // the socket's path (ValidSocketPath)
	// Path is, for a socket, the word of blue's last walk of its path
	// (PathWord): always present for a socket, never for a port.
	Path string `json:"path,omitempty"`
	// Connect is the word of the last connection blue attempted to the
	// destination since it started (SocketConnectWord for a socket,
	// PortConnectWord for a port); absent if there was none.
	Connect string `json:"connect,omitempty"`
}

// Held identifies a grant or statement a machine holds.
type Held struct {
	Serial int64  `json:"serial"`
	Hash   string `json:"hash"` // as Hash returns it
}

// Certificate is the state of one certificate.
type Certificate struct {
	Name        string `json:"name"`                   // the name; for a wildcard, "<label>.<zone>"
	Wildcard    bool   `json:"wildcard,omitempty"`     // whether it is the wildcard certificate for names under Name
	NotAfter    int64  `json:"not_after,omitempty"`    // when it expires; 0 if there is none yet
	LastAttempt int64  `json:"last_attempt,omitempty"` // when it was last attempted; 0 if never
	Failures    int    `json:"failures,omitempty"`     // attempts that have failed in a row
	LastError   string `json:"last_error,omitempty"`   // the last error, as a short text
}

// Refusal is the last grant or statement a machine refused.
type Refusal struct {
	What   string `json:"what"`             // "grant" or "statement"
	Serial int64  `json:"serial,omitempty"` // its serial number, if it could be read
	Reason string `json:"reason"`           // why, as a short fixed text
	Time   int64  `json:"time"`
}

// MaxSessionsPerName is the most live sessions a name may have, and so the
// most a LinkUse may report.
const MaxSessionsPerName = 1024

// LinkUse is what blue knows of a link the grant in force lists: how many
// of its uses its record holds, and how many of its sessions are live.
type LinkUse struct {
	ID       string `json:"id"`       // the link's identifier
	Used     int    `json:"used"`     // 0 to MaxLinkUses
	Sessions int    `json:"sessions"` // 0 to MaxSessionsPerName
}

// Counts are running counts since the machine's state was created.
type Counts struct {
	GrantsRefused uint64 `json:"grants_refused"`
	Displacements uint64 `json:"displacements"`
	Alarms        uint64 `json:"alarms"`
}

// Validate checks every field of r. A report that is not valid in any part is
// refused whole.
//
//   - Format is Format (ErrFormat). PortalKey an Ed25519 public key.
//     Time and StateCreated at least 1.
//   - Grant and Statement, if present: Serial at least 1 and Hash the
//     base64url, without padding, of exactly 32 bytes.
//   - Certificates not nil, at most MaxCertificates, in order, no two alike in both Name and Wildcard;
//     each Name a valid name; NotAfter, LastAttempt and Failures not
//     negative; Failures at most 1,000,000; LastError at most 200 bytes, all
//     printable ASCII (0x20 to 0x7E).
//   - LastRefusal, if present: What is "grant" or "statement"; Serial not
//     negative; Reason from 1 to 100 bytes of printable ASCII; Time at
//     least 1.
//   - Links not nil, at most MaxLinks, ascending by ID with no ID
//     twice; each ID 32 lower-case hex digits, Used from 0 to MaxLinkUses
//     and Sessions from 0 to MaxSessionsPerName. LinksFrom not negative.
//   - Served not nil, at most MaxServed, in ascending order of Name with no
//     Name twice; each Name a valid name; exactly one of Port (1 to 65535)
//     and Socket (ValidSocketPath); Path present exactly for a socket, and
//     then PathWord; Connect, if present, SocketConnectWord for a socket and
//     PortConnectWord for a port.
//   - Network absent or NetworkUnconfined.
func (r *Report) Validate() error {
	if r == nil {
		return invalid(ruleNil)
	}
	if err := checkFormat(r.Format); err != nil {
		return err
	}
	if !validKey(r.PortalKey) {
		return invalid(ruleKey)
	}
	if r.Time < 1 || r.StateCreated < 1 {
		return invalid(ruleReportTime)
	}
	for _, h := range []*Held{r.Grant, r.Statement} {
		if h == nil {
			continue
		}
		if h.Serial < 1 {
			return invalid(ruleHeldSerial)
		}
		if raw, ok := signed.DecodeText(h.Hash); !ok || len(raw) != sha256.Size {
			return invalid(ruleHeldHash)
		}
	}
	if err := r.validateCertificates(); err != nil {
		return err
	}
	if rf := r.LastRefusal; rf != nil {
		if rf.What != "grant" && rf.What != "statement" {
			return invalid(ruleRefusalWhat)
		}
		if rf.Serial < 0 {
			return invalid(ruleRefusalSerial)
		}
		if len(rf.Reason) < 1 || len(rf.Reason) > 100 || !printable(rf.Reason) {
			return invalid(ruleRefusalReason)
		}
		if rf.Time < 1 {
			return invalid(ruleRefusalTime)
		}
	}
	if err := r.validateLinks(); err != nil {
		return err
	}
	if r.Network != "" && r.Network != NetworkUnconfined {
		return invalid(ruleNetworkWord)
	}
	return r.validateServed()
}

// Marshal validates r and returns its payload in the one accepted spelling.
// It returns ErrSize if the payload would exceed MaxReport.
func (r *Report) Marshal() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return canonicalLimited(r, MaxReport)
}

// ParseReport reads a report's payload, with the checks of ParseGrant in the
// same order and the limit MaxReport.
func ParseReport(payload []byte) (*Report, error) {
	r := new(Report)
	if err := parseInto(payload, MaxReport, r, r.Validate); err != nil {
		return nil, err
	}
	return r, nil
}
