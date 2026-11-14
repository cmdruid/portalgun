package registry

import (
	"database/sql"
	"errors"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
)

// Blue is a blue portal, a service host on a private machine.
type Blue struct {
	// Name is one label, unique among all blue portals of all red portals.
	Name string
	// Red is the name of the red portal it is paired to.
	Red string
	// Pair holds what its pairing string carried: portal key (unique among
	// blue portals), certificate key fingerprint, authority, account address
	// and the formats it accepts.
	Pair pairing.Pair
	// Added is when the blue portal was added, Unix seconds. 0 means "before
	// this was recorded": blue portals that came from a version-1 file.
	Added int64
}

const blueCols = `name, red, portal_key, certificate_key, authority, account, formats, added`

func scanBlue(s scanner) (Blue, error) {
	var b Blue
	var f string
	b.Pair.Format = pairing.Format
	if err := s.Scan(&b.Name, &b.Red, &b.Pair.PortalKey, &b.Pair.CertificateKey,
		&b.Pair.Authority, &b.Pair.Account, &f, &b.Added); err != nil {
		return Blue{}, err
	}
	var err error
	b.Pair.Formats, err = decodeFormats(f)
	return b, err
}

func (t *tx) blue(name string) (Blue, error) {
	b, err := scanBlue(t.row(`SELECT `+blueCols+` FROM blue WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Blue{}, ErrNotFound
	}
	return b, err
}

func checkPair(p pairing.Pair) error {
	if err := p.Validate(); err != nil {
		return invalid("the pairing fields do not pass pairing.Pair.Validate")
	}
	if !signsFormat(p.Formats) {
		return invalid("the portal must accept a format this program signs")
	}
	return nil
}

// pairTaken refuses with ErrExists a pair whose portal key, certificate key or
// account belongs to a blue portal other than except. Each is unique: two
// portals sharing a certificate key or an account would each be allowed by
// the other's CAA records. It is enforced by these queries, not by an index,
// so that a file that already holds such a pair still opens.
func (t *tx) pairTaken(p pairing.Pair, except string) error {
	for _, c := range []struct{ q, arg, rule string }{
		{`SELECT 1 FROM blue WHERE portal_key = ? AND name <> ?`, p.PortalKey, "another blue portal has this portal key"},
		{`SELECT 1 FROM blue WHERE certificate_key = ? AND name <> ?`, p.CertificateKey, "another blue portal has this certificate key"},
		{`SELECT 1 FROM blue WHERE account = ? AND name <> ?`, p.Account, "another blue portal has this account with the authority"},
	} {
		ok, err := t.has(c.q, c.arg, except)
		if err != nil {
			return err
		}
		if ok {
			return exists(c.rule)
		}
	}
	return nil
}

// AddBlueAt registers a blue portal paired to red portal red, at time at
// (Unix seconds above zero, kept as Blue.Added). The red portal's pending flag
// is set.
//
// Refused: ErrInvalid for a name that is not one label, a pair that fails
// pairing.Pair.Validate, or a pair whose formats include none that this
// program signs (grant.OldestFormat to grant.Format); ErrNotFound if the red
// portal is not registered; ErrExists if a blue portal of that name (under any
// red) is registered or another blue portal has the portal key, the
// certificate key or the account.
func (r *Registry) AddBlueAt(name, red string, pair pairing.Pair, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if !names.ValidLabel(name) {
		return invalid("a blue portal's name is one label in canonical form")
	}
	if err := checkPair(pair); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		if _, err := t.red(red); err != nil {
			return err
		}
		if ok, err := t.has(`SELECT 1 FROM blue WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("a blue portal of this name is registered")
		}
		if err := t.pairTaken(pair, ""); err != nil {
			return err
		}
		_, err := t.exec(`INSERT INTO blue(`+blueCols+`) VALUES(?,?,?,?,?,?,?,?)`, name, red,
			pair.PortalKey, pair.CertificateKey, pair.Authority, pair.Account, encodeFormats(pair.Formats), at)
		if err != nil {
			return err
		}
		return t.setPending(red)
	})
}

// GetBlue returns the blue portal of that name, or ErrNotFound.
func (r *Registry) GetBlue(name string) (Blue, error) {
	var out Blue
	err := r.do(false, func(t *tx) (err error) {
		out, err = t.blue(name)
		return err
	})
	return out, err
}

// ListBlues returns the blue portals of red portal red, ascending by name; if
// red is empty, all of them. A red that is not registered gives ErrNotFound.
func (r *Registry) ListBlues(red string) ([]Blue, error) {
	var out []Blue
	err := r.do(false, func(t *tx) error {
		q, args := `SELECT `+blueCols+` FROM blue ORDER BY name`, []any(nil)
		if red != "" {
			if _, err := t.red(red); err != nil {
				return err
			}
			q, args = `SELECT `+blueCols+` FROM blue WHERE red = ? ORDER BY name`, []any{red}
		}
		return t.scanAll(q, args, func(rs *sql.Rows) error {
			b, err := scanBlue(rs)
			out = append(out, b)
			return err
		})
	})
	return out, err
}

// RemoveBlue removes a blue portal at time at. In the same transaction its
// names are removed, each name that was active has its holding closed at at
// and is held back (see AddName), the record of its last grant, every grant issued for it, its stored
// report and what check remembered of it are dropped, and its red portal becomes pending. ErrNotFound if there is no such portal.
func (r *Registry) RemoveBlue(name string, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		b, err := t.blue(name)
		if err != nil {
			return err
		}
		var active []string
		err = t.scanAll(`SELECT name FROM name WHERE blue = ? AND state = ? AND kind IN ('static', 'wildcard')`, []any{name, string(StateActive)}, func(rs *sql.Rows) error {
			var n string
			active = append(active, n)
			return rs.Scan(&active[len(active)-1])
		})
		if err != nil {
			return err
		}
		for _, n := range active {
			if err := t.closeHolding(n, at, true); err != nil {
				return err
			}
		}
		for _, q := range []string{
			`DELETE FROM name WHERE blue = ?`,
			`DELETE FROM blue_grant WHERE blue = ?`,
			`DELETE FROM issued_grant WHERE blue = ?`,
			`DELETE FROM report WHERE blue = ?`,
			`DELETE FROM check_memory WHERE blue = ?`,
			`DELETE FROM dismissed_request WHERE blue = ?`,
			`DELETE FROM seen_request WHERE blue = ?`,
			`DELETE FROM blue WHERE name = ?`,
		} {
			if _, err := t.exec(q, name); err != nil {
				return err
			}
		}
		return t.setPending(b.Red)
	})
}

// RePair replaces the pairing fields of an existing blue portal, as when its
// private machine has been set up again (SPEC §4 "Replacing its key is
// pairing again"). The same rules apply as for AddBlue, except that the portal
// key, the certificate key and the account may be its own. Each active name's holding is closed at time at and
// reopened with the new fields (a new key does not hold the name back: it is
// the same blue portal), the grants issued for the old key, its stored report
// and what check remembered of it are deleted, and the red portal becomes
// pending.
func (r *Registry) RePair(name string, pair pairing.Pair, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if err := checkPair(pair); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		b, err := t.blue(name)
		if err != nil {
			return err
		}
		if err := t.pairTaken(pair, name); err != nil {
			return err
		}
		_, err = t.exec(`UPDATE blue SET portal_key=?, certificate_key=?, authority=?, account=?, formats=? WHERE name=?`,
			pair.PortalKey, pair.CertificateKey, pair.Authority, pair.Account, encodeFormats(pair.Formats), name)
		if err != nil {
			return err
		}
		for _, q := range []string{
			`DELETE FROM issued_grant WHERE blue = ?`,
			`DELETE FROM report WHERE blue = ?`,
			`DELETE FROM check_memory WHERE blue = ?`,
		} {
			if _, err := t.exec(q, name); err != nil {
				return err
			}
		}
		var active []string
		err = t.scanAll(`SELECT name FROM name WHERE blue = ? AND state = ? AND kind IN ('static', 'wildcard')`, []any{name, string(StateActive)}, func(rs *sql.Rows) error {
			var n string
			active = append(active, n)
			return rs.Scan(&active[len(active)-1])
		})
		if err != nil {
			return err
		}
		for _, n := range active {
			if err := t.closeHolding(n, at, false); err != nil {
				return err
			}
			if err := t.openHolding(n, name, pair, at); err != nil {
				return err
			}
		}
		return t.setPending(b.Red)
	})
}
