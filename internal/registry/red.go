package registry

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sort"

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
	// that follow each other. It is [1] until a push is accepted, and again
	// after ReplaceRedHost. It is red's word: advice, never a reason to
	// stop signing.
	Formats []int
	// Pending is true while what red holds may differ from what the registry
	// says it should hold; see the package comment.
	Pending bool
	// NameServers and DS are the zone's name servers (canonical names) and
	// DS record texts as recorded by AddSignedRed or SetZoneRecords, each
	// sorted ascending. An empty list means "not recorded": reds added by
	// AddRed and reds from a version-1 file have empty lists.
	NameServers, DS []string
	// Added is when AddSignedRed recorded the red, Unix seconds; 0 means
	// "before this was recorded" (AddRed, version-1 file).
	Added int64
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

const redCols = `name, zone, destination, tunnel_key, formats, pending, name_servers, ds, added`

// defaultFormats is the stored form of a red's formats before it has stated
// any: [1].
const defaultFormats = "1"

type scanner interface{ Scan(...any) error }

func scanRed(s scanner) (Red, error) {
	var r Red
	var f string
	var p int
	var ns, ds string
	if err := s.Scan(&r.Name, &r.Zone, &r.Destination, &r.TunnelKey, &f, &p, &ns, &ds, &r.Added); err != nil {
		return Red{}, err
	}
	var err error
	if json.Unmarshal([]byte(ns), &r.NameServers) != nil || json.Unmarshal([]byte(ds), &r.DS) != nil {
		return Red{}, ErrStorage
	}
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
//
// A red added this way has no recorded name servers or DS records and Added is
// 0; see AddSignedRed.
func (r *Registry) AddRed(name, zone, destination, tunnelKey string) error {
	return r.addRed(name, zone, destination, tunnelKey, nil, nil, 0)
}

// AddSignedRed registers a red portal as AddRed does, with every rule of
// AddRed, and records the zone's name servers and DS records and the time it
// was added (Red.Added). at is Unix seconds above zero. nameServers is 1 to
// 16 valid names (names.Parse), none twice; ds is 1 to 16 texts of 1 to 200
// bytes of printable ASCII (0x20 to 0x7E), none twice. Both are stored sorted
// ascending and returned so. An empty ds is refused with ErrInvalid wrapped
// with a text saying the zone has no DS record: a zone that is not signed is
// not recorded.
func (r *Registry) AddSignedRed(name, zone, destination, tunnelKey string, nameServers, ds []string, at int64) error {
	if err := checkTime(at); err != nil {
		return err
	}
	ns, dss, err := checkZoneRecords(nameServers, ds)
	if err != nil {
		return err
	}
	return r.addRed(name, zone, destination, tunnelKey, ns, dss, at)
}

// checkZoneRecords validates and sorts the recorded DNS of a zone.
func checkZoneRecords(nameServers, ds []string) (ns, dss []string, err error) {
	if len(ds) == 0 {
		return nil, nil, invalid("the zone has no DS record, so it is not signed")
	}
	if len(nameServers) < 1 || len(nameServers) > 16 {
		return nil, nil, invalid("a zone has 1 to 16 name servers")
	}
	if len(ds) > 16 {
		return nil, nil, invalid("a zone has 1 to 16 DS records")
	}
	seen := map[string]bool{}
	for _, s := range nameServers {
		n, err := names.Parse(s)
		if err != nil {
			return nil, nil, invalid("a name server is a valid name")
		}
		if seen[n.String()] {
			return nil, nil, invalid("a name server is listed once")
		}
		seen[n.String()] = true
		ns = append(ns, n.String())
	}
	seen = map[string]bool{}
	for _, s := range ds {
		if len(s) < 1 || !printable(s, 200) {
			return nil, nil, invalid("a DS record is 1 to 200 bytes of printable ASCII")
		}
		if seen[s] {
			return nil, nil, invalid("a DS record is listed once")
		}
		seen[s] = true
		dss = append(dss, s)
	}
	sort.Strings(ns)
	sort.Strings(dss)
	return ns, dss, nil
}

func encodeList(l []string) string {
	if l == nil {
		l = []string{}
	}
	b, _ := json.Marshal(l)
	return string(b)
}

// SetZoneRecords replaces the recorded name servers and DS records of red
// portal red, for a later re-check, with the rules of AddSignedRed. It does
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

func (r *Registry) addRed(name, zone, destination, tunnelKey string, ns, ds []string, at int64) error {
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
		_, err = t.exec(`INSERT INTO red(name, zone, destination, tunnel_key, formats, pending, name_servers, ds, added) VALUES(?,?,?,?,?,1,?,?,?)`,
			name, z.String(), destination, key, defaultFormats, encodeList(ns), encodeList(ds), at)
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

// RemoveRed removes a red portal, what is recorded of its pushes and the
// statements issued for it. A red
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
		for _, q := range []string{`DELETE FROM issued_statement WHERE red = ?`, `DELETE FROM red WHERE name = ?`} {
			if _, err := t.exec(q, name); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReplaceRedHost replaces the tunnel key and the SSH destination of a red
// portal, for a host that has been rebuilt (SPEC §4). The red becomes
// pending, and its formats go back to [1]: what the old host stated says
// nothing about the new one. The statement of the last accepted push is
// forgotten (GetPush's Statement and StatementSigned become zero): the host
// set up again holds none, and the next push names none (SPEC §10, "a push
// says what it replaces"). The record of the last attempt is kept. The new
// key must not belong to another red portal (ErrExists); it may equal the
// red's own.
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
		if _, err := t.exec(`UPDATE red SET destination = ?, tunnel_key = ?, formats = ?,
			push_stmt_serial = 0, push_stmt_hash = '', push_stmt_signed = 0 WHERE name = ?`,
			destination, key, defaultFormats, name); err != nil {
			return err
		}
		return t.setPending(name)
	})
}
