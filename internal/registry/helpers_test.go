package registry

import "github.com/cmdruid/portalgun/internal/grant"

// CheckFixed applies the rules of a fixed name's own values, which need no
// zone and no wildcard: the name valid and in canonical form, the access
// open or restricted, the port 1 to 65535. A route or a socket needs
// CheckFixedWith.
func CheckFixed(name string, access grant.Access, port int) error {
	return CheckFixedWith(name, NameOptions{Access: access, Port: port})
}

// AddFixed registers a fixed name, "<label>.<wildcard label>.<zone>", under the
// registered wildcard it stands under, leading to a port. See AddFixedWith.
func (r *Registry) AddFixed(name string, access grant.Access, port int, at int64) error {
	return r.AddFixedWith(name, NameOptions{Access: access, Port: port}, at)
}

// AddName registers a static name for blue blue, as pending, at time
// at, leading to a port. See AddNameWith.
func (r *Registry) AddName(name, blue string, access grant.Access, port int, at int64) error {
	return r.AddNameWith(name, blue, NameOptions{Access: access, Port: port}, at)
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

// AddRed registers a red. It is pending (nothing has been pushed to
// it).
//
// Refused: ErrInvalid for a name that is not one label (names.ValidLabel),
// a zone that is not a valid name of at least two labels, a bad destination or
// a bad tunnel key; ErrExists if the name or the tunnel key is registered, or
// if the zone equals, lies under or lies above the zone of another red.
//
// A red added this way has no recorded name servers or DS records and Added is
// 0; see AddSignedRed.
func (r *Registry) AddRed(name, zone, destination, tunnelKey string) error {
	return r.addRed(name, zone, destination, tunnelKey, nil, nil, 0)
}

// SetZoneRecords replaces the recorded name servers and DS records of red
// machine red, for a later re-check, with the rules of AddSignedRed. It does
// not set the pending flag. ErrNotFound if red is not registered.
func (r *Registry) SetZoneRecords(red string, nameServers, ds []string) error {
	ns, dss, err := checkZoneRecords(nameServers, ds)
	if err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		if _, err := t.red(red); err != nil {
			return err
		}
		_, err := t.exec(`UPDATE red SET name_servers = ?, ds = ? WHERE name = ?`, encodeList(ns), encodeList(dss), red)
		return err
	})
}

// Grant lifetime limits for SetGrantLifetime, in seconds.
const (
	MinGrantLifetime = 3600
	MaxGrantLifetime = grant.MaxLifetime
)

// SetGrantLifetime sets the grant lifetime in seconds, which must be from
// MinGrantLifetime (one hour) to MaxGrantLifetime (35 days); ErrInvalid
// otherwise.
func (r *Registry) SetGrantLifetime(seconds int64) error {
	if seconds < MinGrantLifetime || seconds > MaxGrantLifetime {
		return invalid("a grant's lifetime is from one hour to 35 days")
	}
	return r.do(true, func(t *tx) error { return t.setMetaInt("grant_lifetime", seconds) })
}
