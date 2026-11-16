package registry

import (
	"database/sql"
	"errors"

	"github.com/cmdruid/portalgun/internal/grant"
)

// ExpiryMargin is how long, in seconds, RecordIssued keeps a grant or
// statement after it has expired.
const ExpiryMargin = 86400

// MaxReport is the longest report envelope SaveReport takes, in bytes.
const MaxReport = 400000

// Issued is one grant or statement the admin signed: its serial number and
// hash, its signing time and its expiry, Unix seconds.
type Issued struct {
	Held            grant.Held
	Signed, Expires int64
}

// IssuedGrant is a grant the admin signed for blue Blue. Links are the
// identifiers of the links it lists, and Pruned those of the credentials of
// Blue's portals its signing dropped (SPEC §6, "Proposed for phase N").
type IssuedGrant struct {
	Blue string
	Issued
	Links, Pruned []string
}

func checkIssued(i Issued) error {
	if !validHeld(i.Held) {
		return invalid("an issued item's serial number and hash are valid")
	}
	if i.Signed <= 0 || i.Expires <= i.Signed {
		return invalid("an issued item expires after it is signed")
	}
	return nil
}

// RecordIssued remembers a tunnel statement for red red and grants for
// its blue machines, all signed by the admin, at time at (Unix seconds above
// zero). Call it before the push that carries them is sent. In the same
// transaction every issued row of that red and of its blue machines whose
// Expires is more than ExpiryMargin (one day) before at is deleted, so a row
// is kept while Expires >= at - ExpiryMargin.
//
// In the same transaction the credentials follow what each grant did to
// them: every link a grant lists whose since is 0, or above the grant's
// serial, gets that serial as its since, and every credential the grant's
// signing pruned is deleted.
//
// The same (blue, hash) or (red, hash) recorded again is one row. Refused with
// ErrInvalid: a held value that is not valid (serial above zero, hash as
// grant.Hash writes it), an Expires not after Signed, a Signed not above zero,
// a grant for a blue that is not a blue of red. ErrNotFound if
// red is not registered. Nothing is recorded on error.
func (r *Registry) RecordIssued(red string, at int64, statement Issued, grants []IssuedGrant) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if err := checkIssued(statement); err != nil {
		return err
	}
	for _, g := range grants {
		if err := checkIssued(g.Issued); err != nil {
			return err
		}
	}
	return r.do(true, func(t *tx) error {
		if _, err := t.red(red); err != nil {
			return err
		}
		for _, g := range grants {
			ok, err := t.has(`SELECT 1 FROM blue WHERE name = ? AND red = ?`, g.Blue, red)
			if err != nil {
				return err
			}
			if !ok {
				return invalid("an issued grant names a machine of this gateway")
			}
		}
		cut := at - ExpiryMargin
		if _, err := t.exec(`DELETE FROM issued_statement WHERE red = ? AND expires < ?`, red, cut); err != nil {
			return err
		}
		if _, err := t.exec(`DELETE FROM issued_grant WHERE expires < ? AND blue IN (SELECT name FROM blue WHERE red = ?)`, cut, red); err != nil {
			return err
		}
		if _, err := t.exec(`INSERT INTO issued_statement(red, hash, serial, signed, expires) VALUES(?,?,?,?,?)
			ON CONFLICT(red, hash) DO NOTHING`, red, statement.Held.Hash, statement.Held.Serial, statement.Signed, statement.Expires); err != nil {
			return err
		}
		for _, g := range grants {
			if _, err := t.exec(`INSERT INTO issued_grant(blue, hash, serial, signed, expires) VALUES(?,?,?,?,?)
				ON CONFLICT(blue, hash) DO NOTHING`, g.Blue, g.Held.Hash, g.Held.Serial, g.Signed, g.Expires); err != nil {
				return err
			}
			if err := t.settleCredentials(g.Blue, g.Held.Serial, g.Links, g.Pruned); err != nil {
				return err
			}
		}
		return nil
	})
}

func (t *tx) issued(q, key string) ([]Issued, error) {
	var out []Issued
	err := t.scanAll(q, []any{key}, func(rs *sql.Rows) error {
		var i Issued
		err := rs.Scan(&i.Held.Hash, &i.Held.Serial, &i.Signed, &i.Expires)
		out = append(out, i)
		return err
	})
	return out, err
}

// IssuedGrants returns the grants recorded by RecordIssued for blue
// blue that have not been pruned, newest first (by Signed, then serial). The
// list is empty for a blue with none. ErrNotFound if it is not
// registered.
func (r *Registry) IssuedGrants(blue string) ([]Issued, error) {
	var out []Issued
	err := r.do(false, func(t *tx) (err error) {
		if _, err = t.blue(blue); err != nil {
			return err
		}
		out, err = t.issued(`SELECT hash, serial, signed, expires FROM issued_grant WHERE blue = ? ORDER BY signed DESC, serial DESC`, blue)
		return err
	})
	return out, err
}

// IssuedStatements returns the tunnel statements recorded by RecordIssued for
// red red that have not been pruned, newest first (by Signed, then
// serial). ErrNotFound if it is not registered.
func (r *Registry) IssuedStatements(red string) ([]Issued, error) {
	var out []Issued
	err := r.do(false, func(t *tx) (err error) {
		if _, err = t.red(red); err != nil {
			return err
		}
		out, err = t.issued(`SELECT hash, serial, signed, expires FROM issued_statement WHERE red = ? ORDER BY signed DESC, serial DESC`, red)
		return err
	})
	return out, err
}

// StoredReport is the newest report the admin has seen for a blue.
type StoredReport struct {
	// Envelope is the report as received; the registry does not read it.
	Envelope []byte
	// Time is the report's own time and Seen the time the admin saw it, Unix
	// seconds.
	Time, Seen int64
}

// SaveReport keeps envelope as the report of blue blue if the registry
// holds none for it, or reportTime is later than the stored report's time;
// otherwise it changes nothing and returns kept == false. seen is the
// admin's clock: a report dated more than MaxReportAhead after seen is never
// kept, and a stored report dated more than that after seen counts as none
// (see ReportAt), so the report given takes its place. The envelope is
// opaque here (the caller has verified it): 1 to MaxReport bytes. reportTime
// and seen are Unix seconds above zero. ErrInvalid for a bad size or time;
// ErrNotFound if blue is not registered.
func (r *Registry) SaveReport(blue string, envelope []byte, reportTime, seen int64) (kept bool, err error) {
	if len(envelope) < 1 || len(envelope) > MaxReport {
		return false, invalid("a report is 1 to 400000 bytes")
	}
	if err := checkTime(reportTime); err != nil {
		return false, err
	}
	if err := checkTime(seen); err != nil {
		return false, err
	}
	err = r.do(true, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		if reportTime-seen > MaxReportAhead {
			return nil
		}
		var old int64
		err := t.row(`SELECT report_time FROM report WHERE blue = ?`, blue).Scan(&old)
		switch {
		case err == nil && reportTime <= old && old-seen <= MaxReportAhead:
			return nil
		case err != nil && !errors.Is(err, sql.ErrNoRows):
			return err
		}
		if _, err := t.exec(`INSERT INTO report(blue, envelope, report_time, seen) VALUES(?,?,?,?)
			ON CONFLICT(blue) DO UPDATE SET envelope = excluded.envelope, report_time = excluded.report_time, seen = excluded.seen`,
			blue, envelope, reportTime, seen); err != nil {
			return err
		}
		kept = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return kept, nil
}

// Report returns the newest report kept for blue blue, and whether
// there is one. ErrNotFound if the blue is not registered.
func (r *Registry) Report(blue string) (StoredReport, bool, error) {
	var out StoredReport
	var ok bool
	err := r.do(false, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		err := t.row(`SELECT envelope, report_time, seen FROM report WHERE blue = ?`, blue).Scan(&out.Envelope, &out.Time, &out.Seen)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		ok = err == nil
		return err
	})
	if err != nil {
		return StoredReport{}, false, err
	}
	return out, ok, nil
}

// MaxReportAhead is how far, in seconds, a report may be dated ahead of the
// admin's clock and still be kept as the newest (SPEC §9).
const MaxReportAhead = 120

// ReportAt returns the newest report kept for blue blue as Report does,
// read at time now (the admin's clock, Unix seconds): a stored report dated
// more than MaxReportAhead after now is treated as absent, so that one report
// from a clock that was once far ahead does not stand for ever (SaveReport
// replaces it with the next report that is not). ErrNotFound if the blue
// machine is not registered.
func (r *Registry) ReportAt(blue string, now int64) (StoredReport, bool, error) {
	rep, ok, err := r.Report(blue)
	if err != nil || !ok || rep.Time-now > MaxReportAhead {
		return StoredReport{}, false, err
	}
	return rep, true, nil
}

// CheckMemory is what check saw of a blue the last time it looked: the
// counts it reported (grants refused, displacements, alarms, and red's count
// of displacements), the creation time of the machine's state, and when check
// looked (Unix seconds).
type CheckMemory struct {
	GrantsRefused, Displacements, Alarms, RedDisplaced uint64
	StateCreated                                       int64
	At                                                 int64
}

// SetCheckMemory replaces what check remembers of blue blue. At must be
// above zero and StateCreated not negative (ErrInvalid); ErrNotFound if blue
// is not registered. Counts above 2^63-1 are kept exactly.
func (r *Registry) SetCheckMemory(blue string, m CheckMemory) error {
	if err := checkTime(m.At); err != nil {
		return err
	}
	if m.StateCreated < 0 {
		return invalid("a state creation time is not negative")
	}
	return r.do(true, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		_, err := t.exec(`INSERT INTO check_memory(blue, grants_refused, displacements, alarms, red_displaced, state_created, at)
			VALUES(?,?,?,?,?,?,?) ON CONFLICT(blue) DO UPDATE SET grants_refused = excluded.grants_refused,
			displacements = excluded.displacements, alarms = excluded.alarms, red_displaced = excluded.red_displaced,
			state_created = excluded.state_created, at = excluded.at`,
			blue, int64(m.GrantsRefused), int64(m.Displacements), int64(m.Alarms), int64(m.RedDisplaced), m.StateCreated, m.At)
		return err
	})
}

// GetCheckMemory returns what check remembers of blue blue, and whether
// it remembers anything. ErrNotFound if the blue is not registered.
func (r *Registry) GetCheckMemory(blue string) (CheckMemory, bool, error) {
	var m CheckMemory
	var ok bool
	err := r.do(false, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		var a, b, c, d int64
		err := t.row(`SELECT grants_refused, displacements, alarms, red_displaced, state_created, at FROM check_memory WHERE blue = ?`, blue).
			Scan(&a, &b, &c, &d, &m.StateCreated, &m.At)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		m.GrantsRefused, m.Displacements, m.Alarms, m.RedDisplaced = uint64(a), uint64(b), uint64(c), uint64(d)
		ok = err == nil
		return err
	})
	if err != nil {
		return CheckMemory{}, false, err
	}
	return m, ok, nil
}
