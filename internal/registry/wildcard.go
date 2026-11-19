package registry

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// WildcardLabel returns the label of a wildcard's name "*.<label>.<zone>": its
// first label after the "*". It returns "" for a name that is not of that
// form.
func WildcardLabel(name string) string {
	rest, ok := strings.CutPrefix(name, "*.")
	if !ok {
		return ""
	}
	l, _, _ := strings.Cut(rest, ".")
	return l
}

// CheckFixedWith is CheckFixed for every option of a fixed name: see
// CheckOptions. An unlisted name's own label is
// names.UnlistedNameLen characters of the random alphabet.
func CheckFixedWith(name string, o NameOptions) error {
	if _, err := checkNameValues(name, KindFixed, o); err != nil {
		return err
	}
	if o.Unlisted {
		label, _, _ := strings.Cut(name, ".")
		if !names.IsRandomLabel(label, names.UnlistedNameLen) {
			return invalid("an unlisted portal's label is 26 random characters")
		}
	}
	return nil
}

// CheckNamesHeld is the rule of how many static and fixed names a machine may
// hold: held is how many it holds now, and one more is refused when that
// would be more than grant.MaxNames (SPEC §8, "The most names a machine
// holds"). It is pure.
func CheckNamesHeld(held int) error {
	if held >= grant.MaxNames {
		return invalid(fmt.Sprintf("this machine already holds the most names a machine may (%d)", grant.MaxNames))
	}
	return nil
}

// namesHeld counts the static and fixed names and the wildcard portals of the
// blue, in any state: each is, or will be, an entry of its grant.
func (t *tx) namesHeld(blue string) (int, error) {
	var n int
	err := t.row(`SELECT COUNT(*) FROM name WHERE blue = ? AND kind IN (?, ?, ?)`,
		blue, string(KindStatic), string(KindFixed), string(KindWildPortal)).Scan(&n)
	if err != nil {
		return 0, ErrStorage
	}
	return n, nil
}

// checkRoomFor refuses a new static or fixed name of the blue if it
// already holds the most a machine may.
func (t *tx) checkRoomFor(blue string) error {
	n, err := t.namesHeld(blue)
	if err != nil {
		return err
	}
	return CheckNamesHeld(n)
}

func (t *tx) setPendingOfBlue(blue string) error {
	var red string
	if err := t.row(`SELECT red FROM blue WHERE name = ?`, blue).Scan(&red); err != nil {
		return err
	}
	return t.setPending(red)
}

// wildcardOf returns the wildcard of blue blue, and whether it has
// one.
func (t *tx) wildcardOf(blue string) (Name, bool, error) {
	w, err := scanName(t.row(`SELECT `+nameCols+` FROM name WHERE blue = ? AND kind = ?`, blue, string(KindWildcard)))
	if errors.Is(err, sql.ErrNoRows) {
		return Name{}, false, nil
	}
	return w, err == nil, err
}

// freeOfWildcard refuses a static name that is the label of a wildcard, or of
// a wildcard held back from blue b at time at: a wildcard's label and a
// static name can never be the same word.
func (t *tx) freeOfWildcard(name string, b Blue, at int64) error {
	w := "*." + name
	if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, w); err != nil || ok {
		if err != nil {
			return err
		}
		return exists("this label is a wildcard's")
	}
	if held, err := t.heldBackFrom(w, b, at); err != nil || held {
		if err != nil {
			return err
		}
		return ErrHeldBack
	}
	return nil
}

// destFree applies the rule of one destination among the names of blue
// machine blue (wildcard portals included, in both directions: the rule is
// symmetric), for a static or fixed name or a wildcard portal with options o, new or changed in
// place: an open name never shares a destination with a restricted one
// (O-9), whichever was there first. A name's destination is the port or the
// socket it leads to, compared by kind and value. The name except, the one
// changed in place (P-B5), is not compared with itself; "" for a new name.
func (t *tx) destFree(blue string, o NameOptions, except string) error {
	dk, dv := DestPort, strconv.Itoa(o.Port)
	if o.Socket != "" {
		dk, dv = DestSocket, o.Socket
	}
	return t.scanAll(`SELECT access FROM name WHERE blue = ? AND dest_kind = ? AND dest_value = ? AND kind IN (?, ?, ?) AND name != ?`,
		[]any{blue, string(dk), dv, string(KindStatic), string(KindFixed), string(KindWildPortal), except}, func(rs *sql.Rows) error {
			var access string
			if err := rs.Scan(&access); err != nil {
				return err
			}
			return CheckSharedDest(o.Access, grant.Access(access))
		})
}

// CheckSharedDest is the rule of two names of one machine that lead to one
// destination (SPEC §6, "Proposed for phase O", O-9): an open portal never
// shares a destination with a restricted one. It returns nil or ErrInvalid
// wrapped with a fixed text. It is pure.
func CheckSharedDest(a, b grant.Access) error {
	if a.Restricted() != b.Restricted() {
		return invalid("an open portal and a restricted one cannot lead to one destination")
	}
	return nil
}

// AddWildcard registers the wildcard name, "*.<label>.<zone>", for blue
// blue, as pending at time at.
//
// Refused: ErrInvalid for a name that is not "*." then exactly one label
// under the zone of the blue's red, or a reserved label;
// ErrNotFound if the blue is not registered; ErrExists if the wildcard
// is registered, the machine has one, or the label is a name's; ErrHeldBack
// if the wildcard, or the label as a static name, was held by another machine
// and is not released and free at at.
func (r *Registry) AddWildcard(name, blue string, at int64) error {
	if err := checkTime(at); err != nil {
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
		rest, ok := strings.CutPrefix(name, "*.")
		if !ok {
			return invalid("a wildcard is *. and one label directly under its gateway's zone")
		}
		n, err := names.Parse(rest)
		if err != nil {
			return invalid("a wildcard is *. and one label directly under its gateway's zone")
		}
		labels, ok := n.Below(zone)
		if !ok || len(labels) != 1 {
			return invalid("a wildcard is *. and one label directly under its gateway's zone")
		}
		if names.Reserved(labels[0]) {
			return invalid("a reserved label cannot be a wildcard's")
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ? AND kind = ?`, name, string(KindWildPortal)); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("a wildcard portal has this label")
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this wildcard is registered")
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, rest); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("a static name has this label")
		}
		if _, has, err := t.wildcardOf(blue); err != nil || has {
			if err != nil {
				return err
			}
			return exists("a machine holds at most one wildcard")
		}
		for _, held := range []string{name, rest} {
			if h, err := t.heldBackFrom(held, b, at); err != nil || h {
				if err != nil {
					return err
				}
				return ErrHeldBack
			}
		}
		return t.insertName(Name{Name: name, Blue: blue, Kind: KindWildcard, Access: grant.AccessOpen,
			Dest: Dest{Kind: DestNone}, State: StatePending, Added: at})
	})
}

// AddFixedWith registers a fixed name, "<label>.<wildcard label>.<zone>",
// under the registered wildcard it stands under, as pending at time at, or
// active if the wildcard is. It belongs to the wildcard's machine.
//
// Refused: ErrInvalid for a name that is not valid and canonical, options
// CheckFixedWith refuses, a name that stands under no registered wildcard, a
// or another name's with another openness (destFree); ErrExists if the name is
// registered.
func (r *Registry) AddFixedWith(name string, o NameOptions, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if err := CheckFixedWith(name, o); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		x, rest, ok := strings.Cut(name, ".")
		if !ok || x == "" {
			return invalid("a fixed name must stand under a wildcard that is registered")
		}
		w, err := t.name("*." + rest)
		if errors.Is(err, ErrNotFound) || err == nil && w.Kind != KindWildcard {
			return invalid("a fixed name must stand under a wildcard that is registered")
		}
		if err != nil {
			return err
		}
		if b, err := t.blue(w.Blue); err != nil {
			return err
		} else if err := CheckPortsAllowed(b.Pair.AllowPorts, o); err != nil {
			return err
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this name is registered")
		}
		if b, err := t.blue(w.Blue); err != nil {
			return err
		} else if b.OwnAuthority() {
			if err := CheckOwnAuthorityFixed(o.Unlisted); err != nil {
				return err
			}
		}
		if err := t.checkRoomFor(w.Blue); err != nil {
			return err
		}
		if err := t.destFree(w.Blue, o, ""); err != nil {
			return err
		}
		if err := t.insertOptions(name, w.Blue, KindFixed, o, w.State, at); err != nil {
			return err
		}
		if w.State == StateActive {
			return t.setPendingOfBlue(w.Blue)
		}
		return nil
	})
}

// CheckPortsAllowed is the rule of a machine that takes sockets only (SPEC §6,
// "Proposed for phase P", D-6): a portal whose destination is a port is
// refused, with ErrSocketsOnly, when the machine was set up without
// --allow-ports (allowPorts false). A destination that is a socket is never
// refused. It is pure.
func CheckPortsAllowed(allowPorts bool, o NameOptions) error {
	if o.Socket == "" && o.Port != 0 && !allowPorts {
		return ErrSocketsOnly
	}
	return nil
}

// AddWildcardPortal registers the wildcard portal "*.<label>.<zone>" for blue
// blue, as pending at time at, leading to the destination in o (SPEC §6,
// "Proposed for phase P", P-C1, P-C3). o's Access must be open (the zero
// Access is not: set it), with exactly one of a port and a socket, no route
// and no Unlisted. A machine may hold several wildcard portals, beside its
// one wildcard; each counts toward grant.MaxNames.
//
// Refused: ErrInvalid for a name that is not "*." then exactly one label
// under the zone of the blue's red, a reserved label, or options
// CheckOptions refuses (restricted access, a route, an unlisted mark, both
// or neither destination); ErrSocketsOnly for a port on a machine set up
// without --allow-ports; ErrNotFound if the blue is not registered; ErrExists
// if the name is registered (as a wildcard portal or as the machine's
// wildcard) or a static name has the label; ErrHeldBack if the wildcard, or
// the label as a static name, was held by another machine and is not
// released and free at at; ErrInvalid also if the machine holds the most
// names (grant.MaxNames) or another name of the machine leads to its
// destination with another openness (destFree).
func (r *Registry) AddWildcardPortal(name, blue string, o NameOptions, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	if err := CheckOptions(KindWildPortal, o); err != nil {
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
		rest, ok := strings.CutPrefix(name, "*.")
		if !ok {
			return invalid("a wildcard portal is *. and one label directly under its gateway's zone")
		}
		n, err := names.Parse(rest)
		if err != nil {
			return invalid("a wildcard portal is *. and one label directly under its gateway's zone")
		}
		labels, ok := n.Below(zone)
		if !ok || len(labels) != 1 {
			return invalid("a wildcard portal is *. and one label directly under its gateway's zone")
		}
		if names.Reserved(labels[0]) {
			return invalid("a reserved label cannot be a wildcard portal's")
		}
		if err := CheckPortsAllowed(b.Pair.AllowPorts, o); err != nil {
			return err
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this wildcard is registered")
		}
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, rest); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("a static name has this label")
		}
		if err := t.checkRoomFor(blue); err != nil {
			return err
		}
		if err := t.destFree(blue, o, ""); err != nil {
			return err
		}
		for _, held := range []string{name, rest} {
			if h, err := t.heldBackFrom(held, b, at); err != nil || h {
				if err != nil {
					return err
				}
				return ErrHeldBack
			}
		}
		n2 := Name{Name: name, Blue: blue, Kind: KindWildPortal, Access: grant.AccessOpen,
			Dest: Dest{Kind: DestPort, Value: strconv.Itoa(o.Port)}, State: StatePending, Added: at}
		if o.Socket != "" {
			n2.Dest = Dest{Kind: DestSocket, Value: o.Socket}
		}
		return t.insertName(n2)
	})
}

// WildcardFor returns the registered wildcard that name would stand under:
// "*." and everything after name's first label. ErrNotFound if there is none.
func (r *Registry) WildcardFor(name string) (Name, error) {
	_, rest, ok := strings.Cut(name, ".")
	if !ok {
		return Name{}, ErrNotFound
	}
	w, err := r.GetName("*." + rest)
	if err != nil {
		return Name{}, err
	}
	if w.Kind != KindWildcard {
		return Name{}, ErrNotFound
	}
	return w, nil
}

// GetWildcard returns the wildcard of blue blue, or ErrNotFound if it
// has none or is not registered.
func (r *Registry) GetWildcard(blue string) (Name, error) {
	var out Name
	err := r.do(false, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		w, has, err := t.wildcardOf(blue)
		if err != nil {
			return err
		}
		if !has {
			return ErrNotFound
		}
		out = w
		return nil
	})
	return out, err
}
