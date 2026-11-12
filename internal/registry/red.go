package registry

import (
	"database/sql"
	"errors"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/signed"
)

// Red is a red portal, the public host that takes the pushed file.
type Red struct {
	// Name is one label, unique among red portals.
	Name string
	// Zone is the zone the red portal serves, at least two labels. No red's
	// zone equals, lies under or lies above another's (SPEC §4 "More than
	// one portal": a name lies in exactly one zone).
	Zone string
	// Destination is the SSH destination: 1 to 255 printable ASCII bytes,
	// no space, not beginning with a hyphen.
	Destination string
	// TunnelKey is red's Ed25519 key as signed.PublicKey.String; unique
	// among red portals.
	TunnelKey string
	// Formats are the grant formats red last said it supports: one, or two
	// that follow each other. It is [1] until a push is accepted.
	Formats []int
	// Pending is true while what red holds may differ from what the registry
	// says it should hold; see the package comment.
	Pending bool
}

func validDestination(s string) bool {
	if len(s) < 1 || len(s) > 255 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func parseTunnelKey(s string) (string, error) {
	k, err := signed.ParsePublicKey(signed.Ed25519, s)
	if err != nil {
		return "", invalid("the tunnel key is not an Ed25519 public key in its accepted form")
	}
	return k.String(), nil
}

const redCols = `name, zone, destination, tunnel_key, formats, pending`

type scanner interface{ Scan(...any) error }

func scanRed(s scanner) (Red, error) {
	var r Red
	var f string
	var p int
	if err := s.Scan(&r.Name, &r.Zone, &r.Destination, &r.TunnelKey, &f, &p); err != nil {
		return Red{}, err
	}
	var err error
	if r.Formats, err = decodeFormats(f); err != nil {
		return Red{}, err
	}
	r.Pending = p != 0
	return r, nil
}

func (t *tx) red(name string) (Red, error) {
	r, err := scanRed(t.row(`SELECT `+redCols+` FROM red WHERE name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Red{}, ErrNotFound
	}
	return r, err
}

func (t *tx) setPending(red string) error {
	_, err := t.exec(`UPDATE red SET pending = 1 WHERE name = ?`, red)
	return err
}

// AddRed registers a red portal. It is pending (nothing has been pushed to
// it) and its formats are [1].
//
// Refused: ErrInvalid for a name that is not one label (names.ValidLabel),
// a zone that is not a valid name of at least two labels, a bad destination or
// a bad tunnel key; ErrExists if the name or the tunnel key is registered, or
// if the zone equals, lies under or lies above the zone of another red portal.
func (r *Registry) AddRed(name, zone, destination, tunnelKey string) error {
	z, key, err := checkRed(name, zone, destination, tunnelKey)
	if err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		if ok, err := t.has(`SELECT 1 FROM red WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("a red portal of this name is registered")
		}
		if ok, err := t.has(`SELECT 1 FROM red WHERE tunnel_key = ?`, key); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("a red portal has this tunnel key")
		}
		var zones []string
		err := t.scanAll(`SELECT zone FROM red`, nil, func(rs *sql.Rows) error {
			var s string
			if err := rs.Scan(&s); err != nil {
				return err
			}
			zones = append(zones, s)
			return nil
		})
		if err != nil {
			return err
		}
		for _, other := range zones {
			o, err := names.Parse(other)
			if err != nil {
				return ErrStorage
			}
			_, under := z.Below(o)
			_, above := o.Below(z)
			if z == o || under || above {
				return exists("a zone may not equal, lie under or lie above another red portal's zone")
			}
		}
		_, err = t.exec(`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending) VALUES(?,?,?,?,?,1)`,
			name, z.String(), destination, key, encodeFormats([]int{1}))
		return err
	})
}

func checkRed(name, zone, destination, tunnelKey string) (names.Name, string, error) {
	if !names.ValidLabel(name) {
		return names.Name{}, "", invalid("a red portal's name is one label in canonical form")
	}
	z, err := names.Parse(zone)
	if err != nil || len(z.Labels()) < 2 {
		return names.Name{}, "", invalid("a zone is a valid name of at least two labels")
	}
	if !validDestination(destination) {
		return names.Name{}, "", invalid("an SSH destination is 1 to 255 printable bytes, no space, not beginning with a hyphen")
	}
	key, err := parseTunnelKey(tunnelKey)
	if err != nil {
		return names.Name{}, "", err
	}
	return z, key, nil
}

// GetRed returns the red portal of that name, or ErrNotFound.
func (r *Registry) GetRed(name string) (Red, error) {
	var out Red
	err := r.do(false, func(t *tx) (err error) {
		out, err = t.red(name)
		return err
	})
	return out, err
}

// ListReds returns every red portal, ascending by name.
func (r *Registry) ListReds() ([]Red, error) {
	var out []Red
	err := r.do(false, func(t *tx) error {
		return t.scanAll(`SELECT `+redCols+` FROM red ORDER BY name`, nil, func(rs *sql.Rows) error {
			x, err := scanRed(rs)
			out = append(out, x)
			return err
		})
	})
	return out, err
}

// RemoveRed removes a red portal and what is recorded of its pushes. A red
// portal that still has blue portals is refused with ErrInUse; ErrNotFound if
// there is none of that name.
func (r *Registry) RemoveRed(name string) error {
	return r.do(true, func(t *tx) error {
		if _, err := t.red(name); err != nil {
			return err
		}
		if ok, err := t.has(`SELECT 1 FROM blue WHERE red = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return ErrInUse
		}
		_, err := t.exec(`DELETE FROM red WHERE name = ?`, name)
		return err
	})
}

// ReplaceRedHost replaces the tunnel key and the SSH destination of a red
// portal, for a host that has been rebuilt (SPEC §4). The red becomes
// pending. The new key must not belong to another red portal (ErrExists); it
// may equal the red's own.
func (r *Registry) ReplaceRedHost(name, destination, tunnelKey string) error {
	if !validDestination(destination) {
		return invalid("an SSH destination is 1 to 255 printable bytes, no space, not beginning with a hyphen")
	}
	key, err := parseTunnelKey(tunnelKey)
	if err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		if _, err := t.red(name); err != nil {
			return err
		}
		if ok, err := t.has(`SELECT 1 FROM red WHERE tunnel_key = ? AND name <> ?`, key, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("another red portal has this tunnel key")
		}
		if _, err := t.exec(`UPDATE red SET destination = ?, tunnel_key = ? WHERE name = ?`, destination, key, name); err != nil {
			return err
		}
		return t.setPending(name)
	})
}
