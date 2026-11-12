package registry

import (
	"database/sql"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// Outcome is how the last attempt to push to a red portal ended.
type Outcome string

// The outcomes of a push.
const (
	OutcomeAccepted    Outcome = "accepted"    // red took the file
	OutcomeRefused     Outcome = "refused"     // red answered and refused it
	OutcomeUnreachable Outcome = "unreachable" // red could not be reached
	OutcomeNoAnswer    Outcome = "no-answer"   // red was reached and gave no answer
)

// MaxDetail is the longest detail or reason text, in bytes.
const MaxDetail = 200

// Push is the record of the last attempt to push to one red portal.
type Push struct {
	// Attempted is false until the first RecordPush; the other fields are
	// then zero.
	Attempted bool
	// At is the time of the last attempt, Unix seconds.
	At      int64
	Outcome Outcome
	// Detail is the cleaned text the caller recorded with it.
	Detail string
	// Statement and StatementSigned are the serial number and hash, and the
	// signing time, of the tunnel statement in the last accepted push; zero
	// before the first accepted push, and again after ReplaceRedHost until
	// the next. A refused or failed attempt does not change them.
	Statement       grant.Held
	StatementSigned int64
}

// PushedGrant is what is recorded of one blue portal's grant in the last
// accepted push.
type PushedGrant struct {
	// Blue is the blue portal's name.
	Blue string
	// Held is the serial number and hash of the grant just signed.
	Held grant.Held
	// Signed and Expires are its signing and expiry times, Unix seconds.
	Signed, Expires int64
	// LeftOut says red left the grant out of what it passes on; Reason is
	// red's reason, as cleaned by the caller (empty unless LeftOut).
	LeftOut bool
	Reason  string
}

// Accepted is what the caller records when red accepted a push.
type Accepted struct {
	// Formats are the formats red stated: one, or two that follow each other.
	Formats []int
	// Statement and StatementSigned describe the tunnel statement pushed.
	Statement       grant.Held
	StatementSigned int64
	// Grants has one entry for each blue portal of the red portal that was
	// in the file, each blue at most once.
	Grants []PushedGrant
}

func validHeld(h grant.Held) bool {
	if h.Serial <= 0 {
		return false
	}
	b, ok := signed.DecodeText(h.Hash)
	return ok && len(b) == 32
}

// RecordPush records the last attempt to push to red portal red, at time at.
//
// outcome is one of the four Outcome values. detail is text the caller has
// already cleaned: at most MaxDetail bytes of printable ASCII, or ErrInvalid.
// acc must be non-nil exactly when the outcome is OutcomeAccepted (ErrInvalid
// otherwise). Not accepted: only the attempt (time, outcome, detail) is
// recorded and the pending flag stays as it is, true if it was. Accepted: the
// pending flag is cleared, red's formats, the statement and the signing time
// are stored, and the record of the blue portals' grants is replaced by
// acc.Grants. Within acc: formats are valid; held serials above zero and
// hashes as grant.Hash writes them; each grant names a blue portal of this
// red, once; Expires is after Signed; a reason is only given with LeftOut and
// obeys the same text rule as detail. ErrNotFound if red is not registered.
func (r *Registry) RecordPush(red string, at int64, outcome Outcome, detail string, acc *Accepted) error {
	if err := checkTime(at); err != nil {
		return err
	}
	switch outcome {
	case OutcomeAccepted, OutcomeRefused, OutcomeUnreachable, OutcomeNoAnswer:
	default:
		return invalid("an outcome is accepted, refused, unreachable or no-answer")
	}
	if !printable(detail, MaxDetail) {
		return invalid("a detail is at most 200 bytes of printable ASCII")
	}
	if (outcome == OutcomeAccepted) != (acc != nil) {
		return invalid("what red accepted is given if and only if the outcome is accepted")
	}
	if acc != nil {
		if err := checkAccepted(acc); err != nil {
			return err
		}
	}
	return r.do(true, func(t *tx) error {
		if _, err := t.red(red); err != nil {
			return err
		}
		if acc == nil {
			_, err := t.exec(`UPDATE red SET push_attempted=1, push_at=?, push_outcome=?, push_detail=? WHERE name=?`,
				at, string(outcome), detail, red)
			return err
		}
		known := map[string]bool{}
		err := t.scanAll(`SELECT name FROM blue WHERE red = ?`, []any{red}, func(rs *sql.Rows) error {
			var n string
			if err := rs.Scan(&n); err != nil {
				return err
			}
			known[n] = true
			return nil
		})
		if err != nil {
			return err
		}
		for _, g := range acc.Grants {
			if !known[g.Blue] {
				return invalid("a pushed grant names a blue portal of this red portal")
			}
		}
		_, err = t.exec(`UPDATE red SET pending=0, formats=?, push_attempted=1, push_at=?, push_outcome=?, push_detail=?,
			push_stmt_serial=?, push_stmt_hash=?, push_stmt_signed=? WHERE name=?`,
			encodeFormats(acc.Formats), at, string(outcome), detail,
			acc.Statement.Serial, acc.Statement.Hash, acc.StatementSigned, red)
		if err != nil {
			return err
		}
		if _, err := t.exec(`DELETE FROM blue_grant WHERE blue IN (SELECT name FROM blue WHERE red = ?)`, red); err != nil {
			return err
		}
		for _, g := range acc.Grants {
			left := 0
			if g.LeftOut {
				left = 1
			}
			if _, err := t.exec(`INSERT INTO blue_grant(blue, serial, hash, signed, expires, left_out, reason) VALUES(?,?,?,?,?,?,?)`,
				g.Blue, g.Held.Serial, g.Held.Hash, g.Signed, g.Expires, left, g.Reason); err != nil {
				return err
			}
		}
		return nil
	})
}

func checkAccepted(a *Accepted) error {
	if !validFormats(a.Formats) {
		return invalid("red's formats are one, or two that follow each other")
	}
	if !validHeld(a.Statement) || a.StatementSigned <= 0 {
		return invalid("the statement's serial number, hash and signing time are valid")
	}
	seen := map[string]bool{}
	for _, g := range a.Grants {
		switch {
		case !validHeld(g.Held):
			return invalid("a pushed grant's serial number and hash are valid")
		case g.Signed <= 0 || g.Expires <= g.Signed:
			return invalid("a pushed grant expires after it is signed")
		case !printable(g.Reason, MaxDetail):
			return invalid("a reason is at most 200 bytes of printable ASCII")
		case g.Reason != "" && !g.LeftOut:
			return invalid("a reason is given only for a grant red left out")
		case seen[g.Blue]:
			return invalid("a blue portal appears once among the pushed grants")
		}
		seen[g.Blue] = true
	}
	return nil
}

// GetPush returns the record of the last push attempt to red portal red.
// ErrNotFound if it is not registered.
func (r *Registry) GetPush(red string) (Push, error) {
	var p Push
	err := r.do(false, func(t *tx) error {
		var att int
		var out string
		err := t.row(`SELECT push_attempted, push_at, push_outcome, push_detail, push_stmt_serial, push_stmt_hash, push_stmt_signed FROM red WHERE name = ?`, red).
			Scan(&att, &p.At, &out, &p.Detail, &p.Statement.Serial, &p.Statement.Hash, &p.StatementSigned)
		if err == sql.ErrNoRows {
			return ErrNotFound
		}
		p.Attempted, p.Outcome = att != 0, Outcome(out)
		return err
	})
	return p, err
}

// PushedGrants returns what is recorded of the grants in red portal red's last
// accepted push, ascending by blue portal. A blue portal added since has none.
// ErrNotFound if the red portal is not registered.
func (r *Registry) PushedGrants(red string) ([]PushedGrant, error) {
	var out []PushedGrant
	err := r.do(false, func(t *tx) error {
		if _, err := t.red(red); err != nil {
			return err
		}
		return t.scanAll(`SELECT g.blue, g.serial, g.hash, g.signed, g.expires, g.left_out, g.reason
			FROM blue_grant g JOIN blue b ON b.name = g.blue WHERE b.red = ? ORDER BY g.blue`, []any{red},
			func(rs *sql.Rows) error {
				var g PushedGrant
				var left int
				err := rs.Scan(&g.Blue, &g.Held.Serial, &g.Held.Hash, &g.Signed, &g.Expires, &left, &g.Reason)
				g.LeftOut = left != 0
				out = append(out, g)
				return err
			})
	})
	return out, err
}
