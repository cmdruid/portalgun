package registry

import (
	"strconv"
	"strings"
)

// SetOptions changes, at time at, the destination and the route of a static
// or fixed name in place (SPEC §6, "Proposed for phase P", P-B1): o is the
// name's options after the change. It keeps the name, its access, its
// unlisted mark (a wildcard portal's destination changes and its access stays
// open; it has no route, P-C14), its keys and links and their since, its state, its history
// and its certificate; o's Access and Unlisted must be the ones the name
// holds. A new destination is judged by destFree against every other name of
// the machine, the name itself excluded (P-B5). It reports whether anything
// changed: options equal to the ones held change nothing, and the red is not
// made pending (P-B6). An active name that changes makes its red pending.
//
// Refused: ErrNotFound if there is no such name; ErrInvalid for a machine's
// wildcard, which has no destination, for options CheckOptions refuses, for
// an access or an unlisted mark other than the one held (access is changed by
// closing and opening), for a route on a wildcard portal, and for a
// destination another name of the machine leads to with another openness;
// ErrSocketsOnly for a port on a machine set up without --allow-ports (D-6).
func (r *Registry) SetOptions(name string, o NameOptions, at int64) (changed bool, err error) {
	if err := checkTime(at); err != nil {
		return false, err
	}
	err = r.do(true, func(t *tx) error {
		n, err := t.name(name)
		if err != nil {
			return err
		}
		if n.Kind == KindWildcard {
			return invalid("a machine's wildcard has no destination")
		}
		if o.Access != n.Access || o.Unlisted != n.Unlisted {
			return invalid("set keeps a portal's access; close it and open it again to change it")
		}
		if err := CheckOptions(n.Kind, o); err != nil {
			return err
		}
		if b, err := t.blue(n.Blue); err != nil {
			return err
		} else if err := CheckPortsAllowed(b.Pair.AllowPorts, o); err != nil {
			return err
		}
		next := withOptions(n, o)
		if sameOptions(n, next) {
			return nil
		}
		if err := t.destFree(n.Blue, o, n.Name); err != nil {
			return err
		}
		var rpath, rmeth string
		var rbody int64
		if next.Route != nil {
			rpath, rmeth, rbody = next.Route.Path, strings.Join(next.Route.Methods, ","), next.Route.MaxBody
		}
		if _, err := t.exec(`UPDATE name SET dest_kind = ?, dest_value = ?, route_path = ?, route_methods = ?, route_max_body = ? WHERE name = ?`,
			string(next.Dest.Kind), next.Dest.Value, rpath, rmeth, rbody, name); err != nil {
			return err
		}
		changed = true
		if n.State == StateActive {
			return t.setPendingOfBlue(n.Blue)
		}
		return nil
	})
	return changed && err == nil, err
}

// withOptions is n with the destination and the route of o, the route's
// methods ascending. o has passed CheckOptions.
func withOptions(n Name, o NameOptions) Name {
	n.Port, n.Socket, n.Route = o.Port, o.Socket, nil
	n.Dest = Dest{Kind: DestPort, Value: strconv.Itoa(o.Port)}
	if o.Socket != "" {
		n.Port, n.Dest = 0, Dest{Kind: DestSocket, Value: o.Socket}
	}
	if o.Route != nil {
		rt, _ := canonicalRoute(*o.Route)
		n.Route = &rt
	}
	return n
}

// sameOptions reports whether a and b lead to the same destination with the
// same route. It is pure.
func sameOptions(a, b Name) bool {
	if a.Dest != b.Dest || (a.Route == nil) != (b.Route == nil) {
		return false
	}
	if a.Route == nil {
		return true
	}
	return a.Route.Path == b.Route.Path && a.Route.MaxBody == b.Route.MaxBody &&
		strings.Join(a.Route.Methods, ",") == strings.Join(b.Route.Methods, ",")
}
