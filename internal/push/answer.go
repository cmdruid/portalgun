// Package push is the receiving end of a push (SPEC §9, §10): the answer red
// gives to a pushed file, the one command the locked account may run, the
// spool directory through which that account hands the file to the running
// red service, and the account's whole job, Receive.
//
// Everything that arrives here is hostile: the pushed file, the command line
// SSH recorded, and, from the service's point of view, the spool's contents,
// which another account wrote. Every parser here has a size limit, never
// panics, and returns errors that hold no part of its input.
package push

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// Format is the format of the answer.
const Format = 1

// MaxAnswer is the longest answer, in bytes.
const MaxAnswer = 64_000

// Results.
const (
	Accepted = "accepted"
	Refused  = "refused"
)

// The reasons a whole file is refused. In an answer, Reason is one of these.
const (
	ReasonSize      = "size"      // larger than grant.MaxPushed
	ReasonSpelling  = "spelling"  // not in the one accepted spelling
	ReasonFormat    = "format"    // a format red does not read
	ReasonStatement = "statement" // the tunnel statement does not verify, or names another key
	ReasonState     = "state"     // red could not write its state
	ReasonBusy      = "busy"      // red could not take the file now
	ReasonExpired   = "expired"   // the statement has expired by red's clock
	ReasonFuture    = "future"    // signed, or numbered, too far ahead of red's clock
	ReasonOlder     = "older"     // older than the file red holds, or another statement with its number
	ReasonLifetime  = "lifetime"  // the statement is valid for longer than the longest lifetime
	// ReasonHeldDiffers: the push named another statement than the one red
	// holds, or none when red holds one (SPEC §10, "a push says what it
	// replaces"). The answer's Held says which red holds.
	ReasonHeldDiffers = "held-differs"
)

// The reasons one grant is left out. In an answer, LeftOut's Reason is one of
// these.
const (
	GrantSignature = "signature"        // the signature does not verify
	GrantForm      = "form"             // not in the accepted form, size or format
	GrantTunnel    = "tunnel"           // names another tunnel than the statement
	GrantPortalKey = "portal-key-taken" // an earlier grant has the same machine key
	GrantNameHeld  = "name-held"        // an earlier grant holds a name or wildcard
	GrantOtherPush = "other-push"       // not signed with the file's statement
	GrantOther     = "other"            // any other reason
)

// The errors of this package. None holds any part of an input.
var (
	// ErrSize: an answer, a file or a reply longer than its limit.
	ErrSize = errors.New("push: larger than the limit")
	// ErrSpelling: an answer that is not byte for byte what Marshal writes.
	ErrSpelling = errors.New("push: not in the one accepted spelling")
	// ErrFormat: an answer in a format this program does not read.
	ErrFormat = errors.New("push: format not supported")
	// ErrInvalid: an answer with a field that breaks its rule.
	ErrInvalid = errors.New("push: a field is not valid")
)

// LeftOut is one grant of the file that red did not take.
type LeftOut struct {
	// Index is the grant's place in the file's list, from 0.
	Index int `json:"index"`
	// Reason is one of the Grant* constants.
	Reason string `json:"reason"`
}

// Answer is red's answer to a push, as JSON in its one accepted spelling:
//
//	{"format":1,"formats":[1],"file":"<43 chars>","result":"accepted",
//	 "reason":"","held":"<43 chars>","left_out":[{"index":2,"reason":"signature"}]}
//
// (on one line) with those fields in that order and no other bytes. Admin
// side: believe it only as far as you believe red (SPEC §9); what a machine
// really holds is known from its signed reports.
type Answer struct {
	// Format is the format of this answer, always Format.
	Format int `json:"format"`
	// Formats are the grant formats red supports: one, or two that follow
	// each other, ascending. Sign grants in a format that is in this list
	// and in the machine's.
	Formats []int `json:"formats"`
	// File is the SHA-256 of the file the answer is about, as
	// signed.EncodeText writes it (43 characters). See FileHash: compare it
	// with the hash of the file you sent.
	File string `json:"file"`
	// Result is Accepted or Refused.
	Result string `json:"result"`
	// Reason is, for Refused, one of the Reason* constants; for Accepted it
	// is the empty string.
	Reason string `json:"reason"`
	// Held is the hash of the statement red holds after handling this push,
	// as grant.Hash writes it (43 characters): the file's own statement when
	// it was accepted, the one red held before when it was refused, and the
	// empty string when red holds none. An accepted answer always has one.
	// The locked account's own refusals ("busy" before the file reached the
	// service, "size") cannot know what red holds and say "".
	Held string `json:"held"`
	// LeftOut lists, for Accepted, the grants left out, in ascending order of
	// Index, each with a Grant* reason. It is never nil: an accepted file
	// that left nothing out has an empty list, written "[]". For Refused it
	// is the empty list as well.
	LeftOut []LeftOut `json:"left_out"`
}

// FileHash returns the SHA-256 of file as signed.EncodeText writes it: the
// value of an answer's File field.
func FileHash(file []byte) string {
	sum := sha256.Sum256(file)
	return signed.EncodeText(sum[:])
}

// SupportedFormats returns the grant formats this program reads, from
// grant.OldestFormat to grant.NewestFormat: the ones red states in its
// answers, one format or two that follow each other (Answer.Validate).
func SupportedFormats() []int {
	if grant.OldestFormat == grant.NewestFormat {
		return []int{grant.NewestFormat}
	}
	return []int{grant.OldestFormat, grant.NewestFormat}
}

// NewRefused returns the answer for a whole file refused for reason (one of
// the Reason* constants), while red holds the statement whose hash is held
// ("" for none).
func NewRefused(file []byte, reason, held string) Answer {
	return Answer{Format: Format, Formats: SupportedFormats(), File: FileHash(file), Result: Refused, Reason: reason, Held: held, LeftOut: []LeftOut{}}
}

// NewAnswer builds the answer for file from what red's judgement of it
// returned, p and err: grant.OpenPushed and then grant.AcceptPushed. It is a
// pure function. If err is not nil the file is refused and p is ignored:
// grant.ErrStatement (whatever it wraps) gives "statement", grant.ErrSize
// "size", grant.ErrFormat "format", grant.ErrSpelling "spelling";
// grant.ErrExpired "expired", grant.ErrFuture and grant.ErrSerialAhead
// "future", grant.ErrSerialLower and grant.ErrSerialReused "older",
// grant.ErrLifetime "lifetime"; and any other error "spelling". Otherwise
// the file is accepted and each p.Rejected becomes a LeftOut: a signature
// that does not verify gives "signature"; an envelope, size, spelling,
// format or other rule of the grant "form"; a grant naming another tunnel
// than the statement "tunnel"; a machine key already taken "portal-key-taken";
// a name or wildcard already held "name-held"; a grant not signed with the
// statement "other-push"; anything else "other". A nil p with a nil err
// counts as a refused file ("spelling").
//
// held is the hash of the statement red held before this file ("" for
// none): a refused file's answer names it, and an accepted file's names the
// hash of the file's own statement (grant.Hash of p.StatementPayload).
func NewAnswer(file []byte, p *grant.Pushed, err error, held string) Answer {
	if err != nil || p == nil {
		return NewRefused(file, fileReason(err), held)
	}
	a := Answer{Format: Format, Formats: SupportedFormats(), File: FileHash(file), Result: Accepted,
		Held: grant.Hash(p.StatementPayload), LeftOut: []LeftOut{}}
	for _, r := range p.Rejected {
		a.LeftOut = append(a.LeftOut, LeftOut{Index: r.Index, Reason: grantReason(r.Err)})
	}
	return a
}

func fileReason(err error) string {
	switch {
	case errors.Is(err, grant.ErrStatement): // first: it wraps its cause
		return ReasonStatement
	case errors.Is(err, grant.ErrSize):
		return ReasonSize
	case errors.Is(err, grant.ErrFormat):
		return ReasonFormat
	case errors.Is(err, grant.ErrSpelling):
		return ReasonSpelling
	case errors.Is(err, grant.ErrExpired):
		return ReasonExpired
	case errors.Is(err, grant.ErrFuture), errors.Is(err, grant.ErrSerialAhead):
		return ReasonFuture
	case errors.Is(err, grant.ErrSerialLower), errors.Is(err, grant.ErrSerialReused):
		return ReasonOlder
	case errors.Is(err, grant.ErrLifetime):
		return ReasonLifetime
	}
	return ReasonSpelling
}

func grantReason(err error) string {
	switch {
	case errors.Is(err, signed.ErrSignature):
		return GrantSignature
	case errors.Is(err, grant.ErrOtherTunnel):
		return GrantTunnel
	case errors.Is(err, grant.ErrPortalKeyTaken):
		return GrantPortalKey
	case errors.Is(err, grant.ErrNameHeld):
		return GrantNameHeld
	case errors.Is(err, grant.ErrOtherPush):
		return GrantOtherPush
	case errors.Is(err, grant.ErrInvalid):
		return GrantForm
	case errors.Is(err, signed.ErrForm), errors.Is(err, signed.ErrSize),
		errors.Is(err, signed.ErrKey), errors.Is(err, signed.ErrAlgorithm), errors.Is(err, signed.ErrKind),
		errors.Is(err, grant.ErrSize), errors.Is(err, grant.ErrSpelling), errors.Is(err, grant.ErrFormat):
		return GrantForm
	}
	return GrantOther
}

func validFileReason(s string) bool {
	switch s {
	case ReasonSize, ReasonSpelling, ReasonFormat, ReasonStatement, ReasonState, ReasonBusy,
		ReasonExpired, ReasonFuture, ReasonOlder, ReasonLifetime, ReasonHeldDiffers:
		return true
	}
	return false
}

func validGrantReason(s string) bool {
	switch s {
	case GrantSignature, GrantForm, GrantTunnel, GrantPortalKey, GrantNameHeld, GrantOtherPush, GrantOther:
		return true
	}
	return false
}

// Validate checks a: Format is Format (ErrFormat); Formats holds one number
// from 1, or two from 1 where the second follows the first; File is 43
// characters of base64url for 32 bytes; Held is the empty string or such a
// hash, and not empty for Accepted; Result is Accepted or Refused;
// Reason is a file reason for Refused and empty for Accepted; LeftOut is not
// nil, is empty for Refused, and for Accepted lists indexes from 0 in strictly
// ascending order with grant reasons (ErrInvalid for each rule broken).
func (a *Answer) Validate() error {
	if a.Format != Format {
		return ErrFormat
	}
	switch len(a.Formats) {
	case 1:
		if a.Formats[0] < 1 {
			return ErrInvalid
		}
	case 2:
		if a.Formats[0] < 1 || a.Formats[1] != a.Formats[0]+1 {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	if h, ok := signed.DecodeText(a.File); !ok || len(h) != sha256.Size {
		return ErrInvalid
	}
	if a.Held != "" && !validHash(a.Held) {
		return ErrInvalid
	}
	if a.LeftOut == nil {
		return ErrInvalid
	}
	switch a.Result {
	case Refused:
		if !validFileReason(a.Reason) || len(a.LeftOut) != 0 {
			return ErrInvalid
		}
	case Accepted:
		if a.Reason != "" || a.Held == "" {
			return ErrInvalid
		}
		prev := -1
		for _, l := range a.LeftOut {
			if l.Index <= prev || !validGrantReason(l.Reason) {
				return ErrInvalid
			}
			prev = l.Index
		}
	default:
		return ErrInvalid
	}
	return nil
}

// Marshal validates a and returns it in its one accepted spelling. It
// returns ErrSize if that would exceed MaxAnswer.
func (a *Answer) Marshal() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return nil, ErrInvalid
	}
	if len(b) > MaxAnswer {
		return nil, ErrSize
	}
	return b, nil
}

// ParseAnswer reads an answer that came from another account. It returns
// ErrSize for more than MaxAnswer bytes (judged before anything is decoded),
// ErrSpelling for bytes that are not JSON for an Answer with no unknown
// field or that are not byte for byte what Marshal writes, and what Validate
// returns for an answer that breaks a rule. Errors hold no part of the input;
// ParseAnswer never panics.
func ParseAnswer(b []byte) (*Answer, error) {
	if len(b) > MaxAnswer {
		return nil, ErrSize
	}
	var a Answer
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return nil, ErrSpelling
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrSpelling
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	again, err := a.Marshal()
	if err != nil || !bytes.Equal(again, b) {
		return nil, ErrSpelling
	}
	return &a, nil
}
