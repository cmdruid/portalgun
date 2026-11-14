package registry

import (
	"database/sql"
	"errors"
	"strconv"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
)

// Kind says what a registered name is.
type Kind string

const (
	// KindStatic is a name of its own: one label directly under the zone.
	KindStatic Kind = "static"
	// KindWildcard is a portal's one wildcard, "*.<label>.<zone>". It has
	// an account, which owns everything under it, and the port block of
	// its random names.
	KindWildcard Kind = "wildcard"
	// KindFixed is a name under a wildcard, with a port and a mode set by
	// the admin. It is the wildcard's account's, and has none of its own.
	KindFixed Kind = "fixed"
	// KindRandom is one random name under a wildcard: always open, leading
	// to whatever port of the wildcard's block the portal maps it to.
	KindRandom Kind = "random"
)

// DestKind says what a name's destination is.
type DestKind string

const (
	// DestPort is a port on the private machine's loopback address; the
	// value is the port as decimal text.
	DestPort DestKind = "port"
	// DestNone is no destination fixed by the admin: a wildcard, and a
	// random name, which the portal maps to a port of the block.
	DestNone DestKind = "none"
)

// Dest is where a name leads: a kind and a value, so that a Unix socket
// later needs no new column.
type Dest struct {
	Kind  DestKind
	Value string
}

// State is where a name is in its life.
type State string

const (
	// StatePending: added, not yet in any grant, no history.
	StatePending State = "pending"
	// StateActive: held; belongs in grants and has an open history row.
	StateActive State = "active"
)

// Name is a registered name.
type Name struct {
	// Name is the full name, exactly one label under its blue portal's red
	// portal's zone, unique across the whole registry.
	Name string
	// Blue is the blue portal that holds (or will hold) it.
	Blue string
	Kind Kind
	// Mode is grant.ModeOpen or grant.ModeLink.
	Mode grant.Mode
	// Dest is where it leads.
	Dest Dest
	// Port is the destination's port, 1 to 65535, if Dest is a port, else 0.
	Port int
	// Account is the owning account, or nil. A wildcard's is the account
	// that owns every name under it; a fixed or random name has none of its
	// own.
	Account *grant.Account
	State   State
	// Generation is, for a link name, a number the registry never gave the
	// name before; 0 for an open name.
	Generation uint64
	// Added is the time it was added, Unix seconds.
	Added int64
	// BlockFirst and BlockLast are, for a wildcard, the port block of its
	// random names, both ends included; 0 and 0 while it has none.
	BlockFirst, BlockLast int
}

const nameCols = `name, blue, kind, mode, dest_kind, dest_value, account_name, account_uid, state, generation, added, block_first, block_last`

func scanName(s scanner) (Name, error) {
	var n Name
	var kind, mode, st, dk, dv string
	var an sql.NullString
	var au sql.NullInt64
	if err := s.Scan(&n.Name, &n.Blue, &kind, &mode, &dk, &dv, &an, &au, &st, &n.Generation, &n.Added, &n.BlockFirst, &n.BlockLast); err != nil {
		return Name{}, err
	}
	n.Kind, n.Mode, n.State = Kind(kind), grant.Mode(mode), State(st)
	n.Dest = Dest{Kind: DestKind(dk), Value: dv}
	if n.Dest.Kind == DestPort {
		port, err := strconv.Atoi(dv)
		if err != nil {
			return Name{}, ErrStorage
		}
		n.Port = port
	}
	if an.Valid {
		n.Account = &grant.Account{Name: an.String, UID: uint32(au.Int64)}
	}
	return n, nil
}

func (t *tx) name(name string) (Name, error) {
	n, err := scanName(t.row(`SELECT `+nameCols+` FROM name WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Name{}, ErrNotFound
	}
	return n, err
}

// validAccount applies SPEC §6 "A name's account": the account name matches
// ^[a-z_][a-z0-9_-]{0,31}$ and is neither "root" nor "nobody"; the number is
// neither 0 nor 65534.
func validAccount(a grant.Account) bool {
	s := a.Name
	if len(s) < 1 || len(s) > 32 || s == "root" || s == "nobody" || a.UID == 0 || a.UID == 65534 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c == '_' ||
			i > 0 && (c >= '0' && c <= '9' || c == '-')
		if !ok {
			return false
		}
	}
	return true
}

// checkNameValues applies the rules of a name's own values, which need no
// zone: the name is valid and canonical, the mode open or link, the port 1 to
// 65535, the account (if any) as SPEC §6 says.
func checkNameValues(name string, mode grant.Mode, port int, account *grant.Account) (names.Name, error) {
	n, err := names.Parse(name)
	if err != nil {
		return names.Name{}, invalid("a name must be valid and in canonical form")
	}
	if mode != grant.ModeOpen && mode != grant.ModeLink {
		return names.Name{}, invalid("a name's mode is open or link")
	}
	if port < 1 || port > 65535 {
		return names.Name{}, invalid("a port is 1 to 65535")
	}
	if account != nil && !validAccount(*account) {
		return names.Name{}, invalid("a name's account is a valid account name, not root or nobody, with a uid that is not 0 or 65534")
	}
	return n, nil
}

// checkNameZone applies the rules of where a name stands: exactly one label
// directly under the zone, and not a reserved one.
func checkNameZone(n, zone names.Name) error {
	labels, ok := n.Below(zone)
	if !ok || len(labels) != 1 {
		return invalid("a name is exactly one label directly under its red portal's zone")
	}
	if names.Reserved(labels[0]) {
		return invalid("a reserved label cannot be a name")
	}
	return nil
}

// CheckName applies, without touching any file, every rule AddName applies to
// a name's own values and place: the name valid, in canonical form and
// exactly one label under zone (a red portal's zone) and not reserved; the
// mode open or link; the port 1 to 65535; the account, if any, as SPEC §6
// says. It returns nil or ErrInvalid wrapped with a fixed text that names the
// rule broken, never any part of the input. It does not know whether the name
// is registered or held back.
func CheckName(name, zone string, mode grant.Mode, port int, account *grant.Account) error {
	n, err := checkNameValues(name, mode, port, account)
	if err != nil {
		return err
	}
	z, err := names.Parse(zone)
	if err != nil {
		return invalid("a zone must be a valid name")
	}
	return checkNameZone(n, z)
}

// AddName registers a static name for blue portal blue, as pending, at time
// at. A link name's generation is the time at in seconds since 1970, or one
// above the highest generation the registry ever gave that name if that is
// not smaller; an open name's is 0. account may be nil.
//
// Refused: ErrInvalid for a name that is not valid (names.Parse), is not
// exactly one label under the zone of the blue portal's red portal, has a
// reserved label (names.Reserved), a mode other than grant.ModeOpen or
// grant.ModeLink, a port outside 1 to 65535, or an account that breaks SPEC §6
// (name matching ^[a-z_][a-z0-9_-]{0,31}$, not "root" or "nobody", uid not 0
// and not 65534); ErrNotFound if the blue portal is not registered; ErrExists
// if the name is registered; ErrHeldBack if the name was held and its last
// holder's portal key is not this blue portal's, and Release has not been
// called for it; ErrInvalid also if the portal holds grant.MaxNames static
// and fixed names already. A name that was only ever pending leaves no history and is
// never held back.
func (r *Registry) AddName(name, blue string, mode grant.Mode, port int, account *grant.Account, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	n, err := checkNameValues(name, mode, port, account)
	if err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		b, err := t.blue(blue)
		if err != nil {
			return err
		}
		red, err := t.red(b.Red)
		if err != nil {
			return err
		}
		zone, err := names.Parse(red.Zone)
		if err != nil {
			return ErrStorage
		}
		if err := checkNameZone(n, zone); err != nil {
			return err
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this name is registered")
		}
		if err := t.checkRoomFor(b.Name); err != nil {
			return err
		}
		if err := t.freeOfWildcard(name, b); err != nil {
			return err
		}
		if err := t.portOutsideBlock(b.Name, port); err != nil {
			return err
		}
		if err := t.portOwnerFree(b.Name, port, account, true); err != nil {
			return err
		}
		if held, err := t.heldBackFrom(name, b); err != nil || held {
			if err != nil {
				return err
			}
			return ErrHeldBack
		}
		var gen uint64
		if mode == grant.ModeLink {
			if gen, err = t.newGeneration(name, 0, at); err != nil {
				return err
			}
		}
		var an any
		var au any
		if account != nil {
			an, au = account.Name, int64(account.UID)
		}
		_, err = t.exec(`INSERT INTO name(`+nameCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,0,0)`,
			name, blue, string(KindStatic), string(mode), string(DestPort), strconv.Itoa(port), an, au, string(StatePending), gen, at)
		return err
	})
}

func (t *tx) rememberGeneration(name string, gen uint64) error {
	_, err := t.exec(`INSERT INTO name_generation(name, highest) VALUES(?, ?)
		ON CONFLICT(name) DO UPDATE SET highest = max(highest, excluded.highest)`, name, gen)
	return err
}

// nextGeneration is the generation a link name is given at time at: the time
// itself, in seconds since 1970, or one above the larger of highest (the
// highest the registry remembers for the name) and current (the name's
// generation now) if that is not smaller. A registry restored from an older
// copy forgets numbers it gave since, but the time has gone on past them all,
// as long as the clock has not gone back. It is pure.
func nextGeneration(highest, current uint64, at int64) uint64 {
	return max(uint64(at), max(highest, current)+1)
}

// newGeneration gives name its next generation at time at (current is the
// name's generation now, 0 for a name being added) and remembers it.
func (t *tx) newGeneration(name string, current uint64, at int64) (uint64, error) {
	var highest uint64
	err := t.row(`SELECT highest FROM name_generation WHERE name = ?`, name).Scan(&highest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	gen := nextGeneration(highest, current, at)
	return gen, t.rememberGeneration(name, gen)
}

// RaiseGeneration gives a link name a new generation number and returns it
// (SPEC §6 "Making a link": a change to the name ends its links): the time at
// in seconds since 1970, or one above the highest the name ever had if that is
// not smaller. If the name is active its red portal becomes pending.
// ErrNotFound if there is no such name; ErrInvalid if it is not a link name.
func (r *Registry) RaiseGeneration(name string, at int64) (uint64, error) {
	if err := checkTime(at); err != nil {
		return 0, err
	}
	var out uint64
	err := r.do(true, func(t *tx) error {
		n, err := t.name(name)
		if err != nil {
			return err
		}
		if n.Mode != grant.ModeLink {
			return invalid("only a link name has links to end")
		}
		if out, err = t.newGeneration(name, n.Generation, at); err != nil {
			return err
		}
		if _, err := t.exec(`UPDATE name SET generation = ? WHERE name = ?`, out, name); err != nil {
			return err
		}
		if n.State == StateActive {
			var red string
			if err := t.row(`SELECT red FROM blue WHERE name = ?`, n.Blue).Scan(&red); err != nil {
				return err
			}
			return t.setPending(red)
		}
		return nil
	})
	return out, err
}

// GetName returns the name, or ErrNotFound.
func (r *Registry) GetName(name string) (Name, error) {
	var out Name
	err := r.do(false, func(t *tx) (err error) {
		out, err = t.name(name)
		return err
	})
	return out, err
}

// ListNames returns the names of blue portal blue, pending and active,
// ascending by name; if blue is empty, every name. A blue portal that is not
// registered gives ErrNotFound.
func (r *Registry) ListNames(blue string) ([]Name, error) {
	return r.names(blue, false)
}

// ActiveNames returns the active names of blue portal blue, ascending by
// name: the ones that belong in its grant. ErrNotFound if the blue portal is
// not registered.
func (r *Registry) ActiveNames(blue string) ([]Name, error) {
	if blue == "" {
		return nil, invalid("a blue portal is named")
	}
	return r.names(blue, true)
}

func (r *Registry) names(blue string, activeOnly bool) ([]Name, error) {
	var out []Name
	err := r.do(false, func(t *tx) error {
		q, args := `SELECT `+nameCols+` FROM name`, []any(nil)
		where := ""
		if blue != "" {
			if _, err := t.blue(blue); err != nil {
				return err
			}
			where, args = ` WHERE blue = ?`, []any{blue}
		}
		if activeOnly {
			where += ` AND state = ?`
			args = append(args, string(StateActive))
		}
		return t.scanAll(q+where+` ORDER BY name`, args, func(rs *sql.Rows) error {
			n, err := scanName(rs)
			out = append(out, n)
			return err
		})
	})
	return out, err
}

// ActivateName makes a pending name active at time at: it opens a history row
// for the blue portal's present pairing, ends any hold-back on the name, and
// makes the red portal pending. Activating a wildcard activates every fixed
// and random name under it; those cannot be activated on their own.
// ErrNotFound if there is no such name; ErrInvalid if it is already active.
func (r *Registry) ActivateName(name string, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		n, err := t.name(name)
		if err != nil {
			return err
		}
		if n.State != StatePending {
			return invalid("only a pending name can be activated")
		}
		if n.Kind == KindFixed || n.Kind == KindRandom {
			return invalid("a name under a wildcard is active when its wildcard is")
		}
		b, err := t.blue(n.Blue)
		if err != nil {
			return err
		}
		if _, err := t.exec(`UPDATE name SET state = ? WHERE name = ?`, string(StateActive), name); err != nil {
			return err
		}
		if n.Kind == KindWildcard {
			// Everything under the wildcard is active with it.
			if _, err := t.exec(`UPDATE name SET state = ? WHERE blue = ? AND kind IN (?, ?)`,
				string(StateActive), n.Blue, string(KindFixed), string(KindRandom)); err != nil {
				return err
			}
		}
		if _, err := t.exec(`DELETE FROM held_back WHERE name = ?`, name); err != nil {
			return err
		}
		if err := t.openHolding(name, b.Name, b.Pair, at); err != nil {
			return err
		}
		return t.setPending(b.Red)
	})
}

// RemoveName deletes a name at time at. If it was active, its history row is
// closed at at, the name is held back (see AddName) and the red portal becomes
// pending; a name that was only pending just goes. Removing a wildcard
// removes every fixed and random name under it and holds the wildcard back as
// a static name is held back; removing a fixed or a random name only removes
// it, and makes the red portal pending if it was active. ErrNotFound if
// there is no such name.
func (r *Registry) RemoveName(name string, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		n, err := t.name(name)
		if err != nil {
			return err
		}
		switch n.Kind {
		case KindWildcard:
			if _, err := t.exec(`DELETE FROM name WHERE blue = ? AND kind IN (?, ?)`,
				n.Blue, string(KindFixed), string(KindRandom)); err != nil {
				return err
			}
		case KindFixed, KindRandom:
			if _, err := t.exec(`DELETE FROM name WHERE name = ?`, name); err != nil {
				return err
			}
			if n.Kind == KindRandom {
				// A block is kept only while random names lead into it.
				left, err := t.has(`SELECT 1 FROM name WHERE blue = ? AND kind = ?`, n.Blue, string(KindRandom))
				if err != nil {
					return err
				}
				if !left {
					if _, err := t.exec(`UPDATE name SET block_first = 0, block_last = 0 WHERE blue = ? AND kind = ?`,
						n.Blue, string(KindWildcard)); err != nil {
						return err
					}
				}
			}
			if n.State == StateActive {
				return t.setPendingOfBlue(n.Blue)
			}
			return nil
		}
		if n.State == StateActive {
			if err := t.closeHolding(name, at, true); err != nil {
				return err
			}
			var red string
			if err := t.row(`SELECT red FROM blue WHERE name = ?`, n.Blue).Scan(&red); err != nil {
				return err
			}
			if err := t.setPending(red); err != nil {
				return err
			}
		}
		_, err = t.exec(`DELETE FROM name WHERE name = ?`, name)
		return err
	})
}

// Release ends the hold-back on a name at time at, so that any blue portal may
// be given it (SPEC §5 "Held back"). The caller has already established that
// DNS and certificates allow it. ErrNotFound if the name is not held back (it
// was never held, or is already released).
func (r *Registry) Release(name string, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		res, err := t.exec(`UPDATE held_back SET released = 1, released_at = ? WHERE name = ? AND released = 0`, at, name)
		if err != nil {
			return err
		}
		if c, err := res.RowsAffected(); err != nil || c == 0 {
			if err != nil {
				return err
			}
			return ErrNotFound
		}
		return nil
	})
}

// heldBackFrom reports whether name is held back from blue portal b: its last
// holder's portal key is not b's and it has not been released.
func (t *tx) heldBackFrom(name string, b Blue) (bool, error) {
	var last string
	var released int
	err := t.row(`SELECT portal_key, released FROM held_back WHERE name = ?`, name).Scan(&last, &released)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	}
	return released == 0 && last != b.Pair.PortalKey, nil
}

// HeldBackFor reports whether name is held back from blue portal blue: whether
// AddName would refuse that portal the name with ErrHeldBack. ErrNotFound if
// the blue portal is not registered.
func (r *Registry) HeldBackFor(name, blue string) (bool, error) {
	var out bool
	err := r.do(false, func(t *tx) error {
		b, err := t.blue(blue)
		if err != nil {
			return err
		}
		out, err = t.heldBackFrom(name, b)
		return err
	})
	return out, err
}

// HeldBack reports whether name is held back: its holding was closed and it
// has not been released.
func (r *Registry) HeldBack(name string) (bool, error) {
	var out bool
	err := r.do(false, func(t *tx) (err error) {
		out, err = t.has(`SELECT 1 FROM held_back WHERE name = ? AND released = 0`, name)
		return err
	})
	return out, err
}

// Holding is one period in which one blue portal, with one set of keys, held a
// name (SPEC §8: "The registry keeps the history of who held each name").
type Holding struct {
	Name           string
	Blue           string
	PortalKey      string
	CertificateKey string // fingerprint
	Account        string // the portal's account address with its authority
	// From is when the holding began, Unix seconds.
	From int64
	// To is when it ended; nil while the name is still held.
	To *int64
}

// History returns every holding of a name, oldest first. A name that was never
// active has none, and that is not an error.
func (r *Registry) History(name string) ([]Holding, error) {
	var out []Holding
	err := r.do(false, func(t *tx) error {
		return t.scanAll(`SELECT name, blue, portal_key, certificate_key, account, from_time, to_time FROM history WHERE name = ? ORDER BY id`,
			[]any{name}, func(rs *sql.Rows) error {
				var h Holding
				var to sql.NullInt64
				if err := rs.Scan(&h.Name, &h.Blue, &h.PortalKey, &h.CertificateKey, &h.Account, &h.From, &to); err != nil {
					return err
				}
				if to.Valid {
					v := to.Int64
					h.To = &v
				}
				out = append(out, h)
				return nil
			})
	})
	return out, err
}

func (t *tx) openHolding(name, blue string, p pairing.Pair, at int64) error {
	_, err := t.exec(`INSERT INTO history(name, blue, portal_key, certificate_key, account, from_time, to_time) VALUES(?,?,?,?,?,?,NULL)`,
		name, blue, p.PortalKey, p.CertificateKey, p.Account, at)
	return err
}

// closeHolding ends the open holding of a name, if any; with holdBack it
// records the closed holder's portal key as the one the name is held back
// for.
func (t *tx) closeHolding(name string, at int64, holdBack bool) error {
	var key string
	err := t.row(`SELECT portal_key FROM history WHERE name = ? AND to_time IS NULL`, name).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := t.exec(`UPDATE history SET to_time = ? WHERE name = ? AND to_time IS NULL`, at, name); err != nil {
		return err
	}
	if !holdBack {
		return nil
	}
	_, err = t.exec(`INSERT INTO held_back(name, portal_key, released, released_at) VALUES(?,?,0,0)
		ON CONFLICT(name) DO UPDATE SET portal_key = excluded.portal_key, released = 0, released_at = 0`, name, key)
	return err
}
