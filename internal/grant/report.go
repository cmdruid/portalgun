package grant

import (
	"crypto/sha256"

	"github.com/cmdruid/portalgun/internal/signed"
)

// Report is the payload of a blue's report: a snapshot of the whole of
// its state (SPEC §4). The admin reads it as hostile input.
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
	LinksFrom int64     `json:"links_from,omitempty"`
	Requests  []Request `json:"requests"` // never nil; ascending by ID
	Counts    Counts    `json:"counts"`

	// Served lists each name blue serves from the grant in force, with where
	// it leads and whose it is; never nil; ascending by Name.
	Served []Served `json:"served"`
}

// MaxServed is the most entries a report's Served may hold.
const MaxServed = 2048

// The destination kinds: a service on 127.0.0.1 at a port, or on a Unix
// socket by its name.
const (
	DestPort   = "port"
	DestSocket = "socket"
)

// Destination is where a name leads: a kind and its value.
type Destination struct {
	Kind   string `json:"kind"`             // DestPort or DestSocket
	Port   int    `json:"port,omitempty"`   // for DestPort: from 1 to 65535
	Socket string `json:"socket,omitempty"` // for DestSocket: the socket's path (ValidSocketPath)
}

// Served is a name blue serves, where it leads and who owns the service,
// and what blue last found of the way there.
type Served struct {
	Name  string      `json:"name"`
	To    Destination `json:"to"`
	Owner *uint32     `json:"owner,omitempty"` // the owner's number; absent if the entry has no account
	// Path is, for a socket, the word of blue's last walk of its path
	// (PathWord); never set for a port.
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

// Request is a local account's pending request for a name (SPEC §6). The
// fields Socket and Route are of format 2 and are written only when set, so
// a request of the format-1 shape is written as format 1 wrote it.
type Request struct {
	ID   string `json:"id"`   // 128 random bits as 32 lower-case hex digits
	Name string `json:"name"` // the name asked for; in format 2, "" for an unlisted portal
	Port int    `json:"port"` // the service's port; in format 2, 0 exactly when Socket is set
	// Socket is the service's socket, by its name (format 2).
	Socket string `json:"socket,omitempty"`
	Mode   Mode   `json:"mode"`
	// Route is the route of a key name, present exactly when Mode.HasKey()
	// (format 2).
	Route   *Route  `json:"route,omitempty"`
	Account Account `json:"account"`
	Made    int64   `json:"made"`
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
//   - Format as for a grant (ErrFormat). PortalKey an Ed25519 public key.
//     Time and StateCreated at least 1.
//   - Grant and Statement, if present: Serial at least 1 and Hash the
//     base64url, without padding, of exactly 32 bytes.
//   - Certificates not nil, in order, no two alike in both Name and Wildcard;
//     each Name a valid name; NotAfter, LastAttempt and Failures not
//     negative; Failures at most 1,000,000; LastError at most 200 bytes, all
//     printable ASCII (0x20 to 0x7E).
//   - LastRefusal, if present: What is "grant" or "statement"; Serial not
//     negative; Reason from 1 to 100 bytes of printable ASCII; Time at
//     least 1.
//   - Links not nil, at most MaxCredentials, ascending by ID with no ID
//     twice; each ID 32 lower-case hex digits, Used from 0 to MaxLinkUses
//     and Sessions from 0 to MaxSessionsPerName. LinksFrom not negative.
//   - Requests not nil, at most 16, in order, no ID twice; each ID 32
//     lower-case hex digits; Account as in a grant; Made at least 1; and no
//     more than four with the same Account.UID. In format 1: no Socket and
//     no Route; Name a valid name; Port from 1024 to 65535; Mode open or
//     link. In format 2: Name empty (an unlisted portal) or a valid name;
//     exactly one of Port (1024 to 65535) and Socket (ValidSocketName); Mode
//     known, and not open when Name is empty; Route as CheckRoute takes it.
//   - Served not nil, at most MaxServed, in ascending order of Name with no
//     Name twice; each Name a valid name; To.Kind is "port" (To.Port from 1 to
//     65535, no To.Socket) or "socket" (To.Port 0 and To.Socket
//     ValidSocketPath); any other kind is refused; Owner, if present, neither 0
//     nor 65534; Path only for a socket, and then PathWord; Connect, if
//     present, SocketConnectWord for a socket and PortConnectWord for a
//     port.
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
	if err := r.validateRequests(); err != nil {
		return err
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
