package grant

import (
	"errors"

	"github.com/cmdruid/portalgun/internal/signed"
)

// ErrStatement is returned by OpenPushed when the file's tunnel statement is
// refused, which refuses the whole file. It is wrapped around the cause.
var ErrStatement = errors.New("grant: the pushed file's tunnel statement is refused")

// Why red leaves one grant of a pushed file out, where the grant itself is
// sound. Each is ErrInvalid with a fixed text.
var (
	// ErrOtherTunnel: the grant names another tunnel than the statement.
	ErrOtherTunnel = invalid(ruleTunnelStmt)
	// ErrPortalKeyTaken: an earlier grant in the file is for the same key.
	ErrPortalKeyTaken = invalid(rulePortalKeyDup)
	// ErrNameHeld: an earlier grant in the file holds one of its names, a
	// wildcard portal's label, or its wildcard.
	ErrNameHeld = invalid(ruleNameHeld)
	// ErrOtherPush: the grant's signing time is not the statement's, so it
	// was not signed in the same push (AcceptPushed).
	ErrOtherPush = invalid(ruleOtherPush)
)

// MarshalPushed builds the file pushed to red from a statement's envelope and
// the envelopes of red's machines' grants, in the one accepted spelling:
//
//	{"format":5,"statement":<envelope>,"grants":[<envelope>,...]}
//
// with the envelopes placed as they are and no other bytes. It does not open
// the envelopes. It returns ErrSize if the file would exceed MaxPushed.
func MarshalPushed(statement []byte, grants [][]byte) ([]byte, error) {
	return buildPushed(Format, statement, grants, MaxPushed)
}

// Pushed is what red takes from a pushed file.
type Pushed struct {
	// Statement is the tunnel statement, and StatementEnvelope the envelope
	// it came in, which red hands to machines as it is.
	Statement         *Statement
	StatementEnvelope []byte
	// StatementPayload is the statement's payload, whose Hash identifies
	// the statement (AcceptStatement).
	StatementPayload []byte
	// Grants are the grants that passed, in the file's order.
	Grants []PushedGrant
	// Rejected are the grants left out, in the file's order.
	Rejected []Rejected
}

// PushedGrant is one grant of a pushed file that passed red's check.
type PushedGrant struct {
	Grant    *Grant
	Envelope []byte // as it came, to hand to the machine
	Hash     string // Hash of its payload
}

// Rejected is one grant of a pushed file that red leaves out.
type Rejected struct {
	Index int   // its place in the file's list, from 0
	Err   error // why: an error from signed.Open or ParseGrant, or a wrapped ErrInvalid
}

// OpenPushed checks a pushed file as red does (SPEC §10). adminKey is the
// admin's key and redKey is red's own tunnel key.
//
// The whole file is refused, and nothing is returned, if: it is longer than
// MaxPushed (ErrSize); it is not in the one accepted spelling (ErrSpelling);
// its format is not supported (ErrFormat); or its statement does not open as
// a Statement under adminKey, does not parse, or does not name redKey as its
// TunnelKey (ErrStatement wrapping the cause).
//
// Each grant is then checked alone: it must open as a Grant under adminKey
// with the limit MaxGrant, parse, name the same Tunnel as the statement, not
// be for a PortalKey that an earlier grant in the file already took, and
// hold no name or wildcard that an earlier grant in the file holds. A grant
// that fails is listed in Rejected and does not affect the others.
//
// OpenPushed checks nothing about time or serial numbers.
func OpenPushed(file []byte, adminKey, redKey signed.PublicKey) (*Pushed, error) {
	return openPushed(file, adminKey, redKey)
}
