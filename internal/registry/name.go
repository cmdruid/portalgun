package registry

import (
	"database/sql"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
)

// Kind says what a registered name is.
type Kind string

const (
	// KindStatic is a name of its own: one label directly under the zone.
	KindStatic Kind = "static"
	// KindWildcard is a machine's one wildcard, "*.<label>.<zone>". It has
	// no destination of its own.
	KindWildcard Kind = "wildcard"
	// KindFixed is a name under a wildcard, with a destination and a mode set
	// by the admin.
	KindFixed Kind = "fixed"
)

// DestKind says what a name's destination is.
type DestKind string

const (
	// DestPort is a port on the private machine's loopback address; the
	// value is the port as decimal text.
	DestPort DestKind = "port"
	// DestSocket is a Unix socket on the private machine; the value is its
	// absolute path.
	DestSocket DestKind = "socket"
	// DestNone is no destination: a wildcard.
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
	// Name is the full name, exactly one label under its blue's red
	// machine's zone, unique across the whole registry.
	Name string
	// Blue is the blue that holds (or will hold) it.
	Blue string
	Kind Kind
	// Mode is one of the four modes of grant.Mode.
	Mode grant.Mode
	// Dest is where it leads.
	Dest Dest
	// Port is the destination's port, 1 to 65535, if Dest is a port, else 0.
	Port int
	// Socket is the destination's socket name if Dest is a socket, else "".
	Socket string
	State  State
	// Route is the one route of a name whose mode has key; nil otherwise.
	Route *grant.Route
	// KeyMaxTTL is the longest life of a key the admin set, in seconds; 0
	// for none.
	KeyMaxTTL int64
	// Door marks a fixed name made by open with no --name.
	Door bool
	// Added is the time it was added, Unix seconds.
	Added int64
}

// nameCols are the columns of a name row that the code reads and writes. The
// columns account_name, account_uid, generation and key_generation stay in
// the table, written empty, until the registry's next schema drops them.
const nameCols = `name, blue, kind, mode, dest_kind, dest_value, state, added, route_path, route_methods, route_max_body, key_max_ttl, door`

func scanName(s scanner) (Name, error) {
	var n Name
	var kind, mode, st, dk, dv, rpath, rmeth string
	var rbody, ttl int64
	var door int
	if err := s.Scan(&n.Name, &n.Blue, &kind, &mode, &dk, &dv, &st, &n.Added,
		&rpath, &rmeth, &rbody, &ttl, &door); err != nil {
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
	if n.Dest.Kind == DestSocket {
		n.Socket = dv
	}
	n.KeyMaxTTL, n.Door = ttl, door != 0
	if rpath != "" {
		n.Route = &grant.Route{Path: rpath, Methods: strings.Split(rmeth, ","), MaxBody: rbody}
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

// NameOptions are the values of a static or fixed name that the admin sets:
// the mode, where it leads (exactly one of Port and Socket), and, when the mode has key, the route and the longest life
// of a key. Door marks a fixed name made by open with no --name.
type NameOptions struct {
	Mode   grant.Mode
	Port   int    // 1 to 65535, or 0 with Socket
	Socket string // a grant.ValidSocketPath, or "" with Port
	// Route is given exactly when Mode has key. Its Methods may be in any
	// order; they are stored ascending.
	Route *grant.Route
	// KeyMaxTTL is the longest life of a key in seconds, 0 for none; only
	// with a mode that has key, at most grant.MaxKeyTTL.
	KeyMaxTTL int64
	Door      bool // a fixed name only
}

// routeMethods are the methods a route may allow, ascending.
var routeMethods = []string{"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"}

// canonicalRoute returns r with its methods ascending, or false if the path
// is not plain, a method is not one a route may allow or is repeated, there
// are none, or the body is not from 0 to grant.MaxRouteBody. It is pure.
func canonicalRoute(r grant.Route) (grant.Route, bool) {
	if !grant.PlainPath(r.Path) || len(r.Methods) == 0 || r.MaxBody < 0 || r.MaxBody > grant.MaxRouteBody {
		return grant.Route{}, false
	}
	ms := append([]string(nil), r.Methods...)
	sort.Strings(ms)
	for i, m := range ms {
		if i > 0 && ms[i-1] == m {
			return grant.Route{}, false
		}
		known := false
		for _, k := range routeMethods {
			known = known || k == m
		}
		if !known {
			return grant.Route{}, false
		}
	}
	return grant.Route{Path: r.Path, Methods: ms, MaxBody: r.MaxBody}, true
}

// CheckOptions applies the rules of a static or fixed name's own options,
// which need no zone and no other name (SPEC §6, "Proposed for phase K"): the
// mode is one of the four; exactly one of a port (1 to 65535) and a socket
// (grant.ValidSocketPath); a route
// (plain path, methods, body to grant.MaxRouteBody) exactly when the mode has
// key; a longest life of a key (0 to grant.MaxKeyTTL) only then; a door only
// on a fixed name. kind is KindStatic or KindFixed. It returns nil or
// ErrInvalid wrapped with a fixed text, never any part of the input. It is
// pure.
func CheckOptions(kind Kind, o NameOptions) error {
	if !o.Mode.Known() {
		return invalid("a name's mode is open, link, key or link,key")
	}
	if o.Port != 0 && o.Socket != "" {
		return invalid("a name leads to exactly one of a port and a socket")
	}
	if o.Socket == "" && (o.Port < 1 || o.Port > 65535) {
		return invalid("a port is 1 to 65535")
	}
	if o.Socket != "" && !grant.ValidSocketPath(o.Socket) {
		return invalid("a socket is a plain absolute path of at most 256 bytes")
	}
	if o.Mode.HasKey() != (o.Route != nil) {
		return invalid("a route is given exactly when the mode has key")
	}
	if o.Route != nil {
		if _, ok := canonicalRoute(*o.Route); !ok {
			return invalid("a route is a plain path, one or more of DELETE GET HEAD OPTIONS PATCH POST PUT, and a body of 0 to 16 MiB")
		}
	}
	if o.KeyMaxTTL != 0 && !o.Mode.HasKey() {
		return invalid("a key's longest life is given only when the mode has key")
	}
	if o.KeyMaxTTL < 0 || o.KeyMaxTTL > grant.MaxKeyTTL {
		return invalid("a key's longest life is 0 to ten years")
	}
	if o.Door && kind != KindFixed {
		return invalid("only a named portal can be unlisted")
	}
	return nil
}

// checkNameValues applies the rules of a name's own values, which need no
// zone: the name is valid and canonical, and CheckOptions holds.
func checkNameValues(name string, kind Kind, o NameOptions) (names.Name, error) {
	n, err := names.Parse(name)
	if err != nil {
		return names.Name{}, invalid("a name must be valid and in canonical form")
	}
	if err := CheckOptions(kind, o); err != nil {
		return names.Name{}, err
	}
	return n, nil
}

// checkNameZone applies the rules of where a name stands: exactly one label
// directly under the zone, and not a reserved one.
func checkNameZone(n, zone names.Name) error {
	labels, ok := n.Below(zone)
	if !ok || len(labels) != 1 {
		return invalid("a name is exactly one label directly under its gateway's zone")
	}
	if names.Reserved(labels[0]) {
		return invalid("a reserved label cannot be a name")
	}
	return nil
}

// AddName registers a static name for blue blue, as pending, at time
// at, leading to a port. See AddNameWith.
func (r *Registry) AddName(name, blue string, mode grant.Mode, port int, at int64) error {
	return r.AddNameWith(name, blue, NameOptions{Mode: mode, Port: port}, at)
}

// AddNameWith registers a static name for blue blue, as pending, at
// time at.
//
// Refused: ErrInvalid for a name that is not valid (names.Parse), is not
// exactly one label under the zone of the blue's red, has a
// reserved label (names.Reserved), or options CheckOptions refuses; ErrNotFound
// if the blue is not registered; ErrExists if the name is registered;
// ErrHeldBack if the name was held and its last holder's machine key is not
// this blue's, and Release has not been called for it; ErrInvalid also
// if the machine holds grant.MaxNames static and fixed names already, or if
// another name of the machine leads to its destination with another
// openness (see destFree).
func (r *Registry) AddNameWith(name, blue string, o NameOptions, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	n, err := checkNameValues(name, KindStatic, o)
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
		if err := t.destFree(b.Name, o); err != nil {
			return err
		}
		if held, err := t.heldBackFrom(name, b); err != nil || held {
			if err != nil {
				return err
			}
			return ErrHeldBack
		}
		return t.insertOptions(name, b.Name, KindStatic, o, StatePending, at)
	})
}

// insertOptions stores a new static or fixed name.
func (t *tx) insertOptions(name, blue string, kind Kind, o NameOptions, st State, at int64) error {
	n := Name{Name: name, Blue: blue, Kind: kind, Mode: o.Mode, State: st, Added: at,
		KeyMaxTTL: o.KeyMaxTTL, Door: o.Door}
	if o.Socket != "" {
		n.Dest = Dest{Kind: DestSocket, Value: o.Socket}
	} else {
		n.Dest = Dest{Kind: DestPort, Value: strconv.Itoa(o.Port)}
	}
	if o.Mode.HasKey() {
		rt, _ := canonicalRoute(*o.Route)
		n.Route = &rt
	}
	return t.insertName(n)
}

// insertName stores a name row with every column.
func (t *tx) insertName(n Name) error {
	var rpath, rmeth string
	var rbody int64
	if n.Route != nil {
		rpath, rmeth, rbody = n.Route.Path, strings.Join(n.Route.Methods, ","), n.Route.MaxBody
	}
	door := 0
	if n.Door {
		door = 1
	}
	_, err := t.exec(`INSERT INTO name(`+nameCols+`, generation) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,0)`,
		n.Name, n.Blue, string(n.Kind), string(n.Mode), string(n.Dest.Kind), n.Dest.Value,
		string(n.State), n.Added,
		rpath, rmeth, rbody, n.KeyMaxTTL, door)
	return err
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

// ListNames returns the names of blue blue, pending and active,
// ascending by name; if blue is empty, every name. A blue that is not
// registered gives ErrNotFound.
func (r *Registry) ListNames(blue string) ([]Name, error) {
	return r.names(blue, false)
}

// ActiveNames returns the active names of blue blue, ascending by
// name: the ones that belong in its grant. ErrNotFound if the blue is
// not registered.
func (r *Registry) ActiveNames(blue string) ([]Name, error) {
	if blue == "" {
		return nil, invalid("a machine is named")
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
// for the blue's present pairing, ends any hold-back on the name, and
// makes the red pending. Activating a wildcard activates every fixed
// name under it; those cannot be activated on their own.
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
		if n.Kind == KindFixed {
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
			if _, err := t.exec(`UPDATE name SET state = ? WHERE blue = ? AND kind = ?`,
				string(StateActive), n.Blue, string(KindFixed)); err != nil {
				return err
			}
		}
		if _, err := t.exec(`DELETE FROM held_back WHERE name = ?`, name); err != nil {
			return err
		}
		if err := t.openHolding(name, b.Name, b.pairFor(n.Kind), at); err != nil {
			return err
		}
		return t.setPending(b.Red)
	})
}

// RemoveName deletes a name at time at. If it was active, its history row is
// closed at at, the name is held back (see AddName) and the red becomes
// pending; a name that was only pending just goes. Removing a wildcard
// removes every fixed name under it and holds the wildcard back as
// a static name is held back; removing a fixed name only removes
// it, and makes the red pending if it was active. ErrNotFound if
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
			if _, err := t.exec(`DELETE FROM name WHERE blue = ? AND kind = ?`,
				n.Blue, string(KindFixed)); err != nil {
				return err
			}
		case KindFixed:
			if _, err := t.exec(`DELETE FROM name WHERE name = ?`, name); err != nil {
				return err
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

// Release ends the hold-back on a name at time at, so that any blue may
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

// heldBackFrom reports whether name is held back from blue b: its last
// holder's machine key is not b's and it has not been released.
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

// HeldBackFor reports whether name is held back from blue blue: whether
// AddName would refuse that machine the name with ErrHeldBack. ErrNotFound if
// the blue is not registered.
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

// Holding is one period in which one blue, with one set of keys, held a
// name (SPEC §8: "The registry keeps the history of who held each name").
type Holding struct {
	Name           string
	Blue           string
	PortalKey      string
	CertificateKey string // fingerprint
	Account        string // the machine's account address with its authority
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
// records the closed holder's machine key as the one the name is held back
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
