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
	// WildcardAuthority and WildcardAccount are the authority (its CAA
	// identity) and the account address that issue the portal's wildcard,
	// when they are not the portal's own. Both are empty, or both are set.
	WildcardAuthority string
	WildcardAccount   string
}

// OwnAuthority reports whether the portal's wildcard is issued under an
// account of its own.
func (b Blue) OwnAuthority() bool { return b.WildcardAccount != "" }

// WildcardPair is the pair a wildcard's CAA record names: the wildcard's own
// authority and account when set, the portal's first pair otherwise. A static
// name always uses Pair.
func (b Blue) WildcardPair() pairing.Pair {
	p := b.Pair
	if b.OwnAuthority() {
		p.Authority, p.Account = b.WildcardAuthority, b.WildcardAccount
	}
	return p
}

// pairFor is the pair that issues a name of kind: the wildcard's pair for a
// wildcard, the portal's own for any other.
func (b Blue) pairFor(kind Kind) pairing.Pair {
	if kind == KindWildcard {
		return b.WildcardPair()
	}
	return b.Pair
}

const blueCols = `name, red, portal_key, certificate_key, authority, account, formats, added`

// blueSel is blueCols and the wildcard's own pair, as scanBlue reads them.
const blueSel = blueCols + `, wildcard_authority, wildcard_account`

func scanBlue(s scanner) (Blue, error) {
	var b Blue
	var f string
	b.Pair.Format = pairing.Format
	if err := s.Scan(&b.Name, &b.Red, &b.Pair.PortalKey, &b.Pair.CertificateKey,
		&b.Pair.Authority, &b.Pair.Account, &f, &b.Added, &b.WildcardAuthority, &b.WildcardAccount); err != nil {
		return Blue{}, err
	}
	var err error
	b.Pair.Formats, err = decodeFormats(f)
	return b, err
}

func (t *tx) blue(name string) (Blue, error) {
	b, err := scanBlue(t.row(`SELECT `+blueSel+` FROM blue WHERE name = ?`, name))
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
		{`SELECT 1 FROM blue WHERE (account = ?1 OR wildcard_account = ?1) AND name <> ?2`, p.Account, "another blue portal has this account, as its own or as its wildcard's"},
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
		q, args := `SELECT `+blueSel+` FROM blue ORDER BY name`, []any(nil)
		if red != "" {
			if _, err := t.red(red); err != nil {
				return err
			}
			q, args = `SELECT `+blueSel+` FROM blue WHERE red = ? ORDER BY name`, []any{red}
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

// ownAuthorityRule is the one sentence that refuses every name but a door
// under a wildcard that has an authority of its own.
const ownAuthorityRule = "a wildcard with an authority of its own holds door names only"

// CheckOwnAuthorityRandom is the rule for random names under a wildcard that
// has an authority of its own: it takes none, and no port block, which only
// random names use. random is how many are asked for.
func CheckOwnAuthorityRandom(random, first, last int) error {
	if random > 0 || first != 0 || last != 0 {
		return invalid(ownAuthorityRule)
	}
	return nil
}

// CheckOwnAuthorityFixed is the rule for a fixed name under a wildcard that
// has an authority of its own: it must be a door.
func CheckOwnAuthorityFixed(door bool) error {
	if !door {
		return invalid(ownAuthorityRule)
	}
	return nil
}

// SetWildcardAccount records the authority (CAA identity) and the account
// address under which blue portal blue's wildcard is issued, beside its first
// pair. Setting the values it has is a no-op. It is set before the wildcard
// is added, so that the wildcard's CAA record names it from the start.
//
// Refused: ErrNotFound if the portal is not registered; ErrInvalid for an
// authority that is not a name of two labels or more, an address that is not
// an account address, or while the portal holds a wildcard (remove the
// wildcard first); ErrExists if the address is any portal's account, first
// or wildcard's, the portal's own first account included. With a different
// pair already set and no wildcard held, the new one replaces it.
func (r *Registry) SetWildcardAccount(blue, authority, account string) error {
	if a, err := names.Parse(authority); err != nil || len(a.Labels()) < 2 {
		return invalid("the wildcard's authority is a name of at least two labels")
	}
	if !pairing.ValidAccount(account) {
		return invalid("the wildcard's account is an account address")
	}
	return r.do(true, func(t *tx) error {
		b, err := t.blue(blue)
		if err != nil {
			return err
		}
		if b.WildcardAuthority == authority && b.WildcardAccount == account {
			return nil
		}
		if _, has, err := t.wildcardOf(blue); err != nil {
			return err
		} else if has {
			return invalid("the portal holds a wildcard, whose CAA record names its account: remove the wildcard first, then set the wildcard's account, then add the wildcard")
		}
		if ok, err := t.has(`SELECT 1 FROM blue WHERE (account = ?1 OR wildcard_account = ?1) AND name <> ?2`, account, blue); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("another blue portal has this account, as its own or as its wildcard's")
		}
		if b.Pair.Account == account {
			return exists("this is the portal's own first account")
		}
		_, err = t.exec(`UPDATE blue SET wildcard_authority = ?, wildcard_account = ? WHERE name = ?`, authority, account, blue)
		return err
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
		var active []Name
		err = t.scanAll(`SELECT `+nameCols+` FROM name WHERE blue = ? AND state = ? AND kind IN ('static', 'wildcard')`, []any{name, string(StateActive)}, func(rs *sql.Rows) error {
			n, err := scanName(rs)
			active = append(active, n)
			return err
		})
		if err != nil {
			return err
		}
		nb := b
		nb.Pair = pair
		for _, n := range active {
			if err := t.closeHolding(n.Name, at, false); err != nil {
				return err
			}
			if err := t.openHolding(n.Name, name, nb.pairFor(n.Kind), at); err != nil {
				return err
			}
		}
		return t.setPending(b.Red)
	})
}
