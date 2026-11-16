package registry

import (
	"crypto/sha256"
	"database/sql"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// CredentialKind says whether a credential is a key or a link.
type CredentialKind string

const (
	// CredentialKey is a key: a program's way in to a portal whose access has
	// key.
	CredentialKey CredentialKind = "key"
	// CredentialLink is a magic link to a portal whose access has link.
	CredentialLink CredentialKind = "link"
)

// Credential is a key or a link of a portal, as the admin made it (SPEC §6,
// "Proposed for phase N"). The registry holds its tagged hash, never its
// secret: the secret is shown once, when it is made, and kept nowhere.
type Credential struct {
	// ID is 16 random bytes as 32 lower-case hex digits, unique in the
	// registry.
	ID string
	// Name is the portal's full name.
	Name string
	Kind CredentialKind
	// Hash is the tagged hash of the secret as a grant lists it (key.Hash.Text
	// or link.Hash.Text), unique in the registry.
	Hash string
	// Made is when the admin made it, Unix seconds.
	Made int64
	// Expires is when it ends, Unix seconds; 0 for a key that has no end.
	Expires int64
	// Payload is told to the service with every request (grant.ValidPayload).
	Payload string
	// Since is, for a link, the serial of the first grant that listed it; 0
	// until a grant has. Always 0 for a key.
	Since int64
	// Uses, Session and Idle are a link's (grant.Link); 0 for a key.
	Uses          int
	Session, Idle int64
}

// The rules of a credential's own values (CheckCredential).
const (
	ruleCredID      = "a credential's identifier is 32 lower-case hex digits"
	ruleCredHash    = "a credential's hash is base64url of 32 bytes"
	ruleCredKind    = "a credential is a key or a link"
	ruleCredPayload = "a payload is at most 128 bytes of printable ASCII, not beginning or ending with a space"
	ruleCredKey     = "a key has an expiry of 0 or after it was made, and no uses, session, idle or since"
	ruleCredLink    = "a link expires after it was made and at most seven days after, has 1 to 10 uses, a session of up to seven days and an idle time up to its session, and since 0"
	ruleCredAccess  = "a key is made for a portal whose access has key, and a link for one whose access has link"
	ruleCredActive  = "a key or a link is made for an active portal"
	ruleCredKeys    = "a portal holds at most 16 keys"
	ruleCredLinks   = "a portal holds at most 16 links"
	ruleCredPool    = "a machine holds at most 300 keys and links"
)

func lowerHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return true
}

// CheckCredential applies the rules of a new credential's own values: an
// identifier of 32 lower-case hex digits; a hash that is base64url of 32
// bytes in its one spelling; a time made above zero; a payload by
// grant.ValidPayload; a key with Expires 0 or after Made and no link field;
// a link with Expires after Made and at most grant.CredentialWindow after
// it, Uses 1 to grant.MaxLinkUses, Session 1 to grant.MaxLinkSession, Idle 1
// to Session, and Since 0. It returns nil or ErrInvalid wrapped with a fixed
// text, never any part of c. It is pure.
func CheckCredential(c Credential) error {
	if !lowerHex32(c.ID) {
		return invalid(ruleCredID)
	}
	if raw, ok := signed.DecodeText(c.Hash); !ok || len(raw) != sha256.Size {
		return invalid(ruleCredHash)
	}
	if err := checkTime(c.Made); err != nil {
		return err
	}
	if !grant.ValidPayload(c.Payload) {
		return invalid(ruleCredPayload)
	}
	switch c.Kind {
	case CredentialKey:
		if c.Expires != 0 && c.Expires <= c.Made || c.Uses != 0 || c.Session != 0 || c.Idle != 0 || c.Since != 0 {
			return invalid(ruleCredKey)
		}
	case CredentialLink:
		if c.Expires <= c.Made || c.Expires-c.Made > grant.CredentialWindow ||
			c.Uses < 1 || c.Uses > grant.MaxLinkUses ||
			c.Session < 1 || c.Session > grant.MaxLinkSession ||
			c.Idle < 1 || c.Idle > c.Session || c.Since != 0 {
			return invalid(ruleCredLink)
		}
	default:
		return invalid(ruleCredKind)
	}
	return nil
}

const credCols = `id, name, kind, hash, made, expires, payload, since, uses, session, idle`

func scanCredential(s scanner) (Credential, error) {
	var c Credential
	var kind string
	err := s.Scan(&c.ID, &c.Name, &kind, &c.Hash, &c.Made, &c.Expires, &c.Payload, &c.Since, &c.Uses, &c.Session, &c.Idle)
	c.Kind = CredentialKind(kind)
	return c, err
}

// AddCredential records a new key or link of the portal c.Name. The
// portal's red becomes pending.
//
// Refused, with nothing changed: ErrInvalid for values CheckCredential
// refuses, a portal that is not active, a key of a portal whose access has
// no key or a link of one whose access has no link, a portal that holds
// grant.MaxKeysPerPortal keys (or grant.MaxLinksPerPortal links) already,
// and a machine whose portals hold grant.MaxCredentials keys and links
// already; ErrNotFound if the portal is not registered; ErrExists if the
// identifier or the hash is registered.
func (r *Registry) AddCredential(c Credential) error {
	if err := CheckCredential(c); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		n, err := t.name(c.Name)
		if err != nil {
			return err
		}
		if n.Kind == KindWildcard || c.Kind == CredentialKey && !n.Mode.HasKey() || c.Kind == CredentialLink && !n.Mode.HasLink() {
			return invalid(ruleCredAccess)
		}
		if n.State != StateActive {
			return invalid(ruleCredActive)
		}
		var mine, pool int
		if err := t.row(`SELECT count(*) FROM credential WHERE name = ? AND kind = ?`, c.Name, string(c.Kind)).Scan(&mine); err != nil {
			return err
		}
		if err := t.row(`SELECT count(*) FROM credential WHERE name IN (SELECT name FROM name WHERE blue = ?)`, n.Blue).Scan(&pool); err != nil {
			return err
		}
		switch {
		case c.Kind == CredentialKey && mine >= grant.MaxKeysPerPortal:
			return invalid(ruleCredKeys)
		case c.Kind == CredentialLink && mine >= grant.MaxLinksPerPortal:
			return invalid(ruleCredLinks)
		case pool >= grant.MaxCredentials:
			return invalid(ruleCredPool)
		}
		if ok, err := t.has(`SELECT 1 FROM credential WHERE id = ? OR hash = ?`, c.ID, c.Hash); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this identifier or hash is registered")
		}
		if _, err := t.exec(`INSERT INTO credential(`+credCols+`) VALUES(?,?,?,?,?,?,?,0,?,?,?)`,
			c.ID, c.Name, string(c.Kind), c.Hash, c.Made, c.Expires, c.Payload, c.Uses, c.Session, c.Idle); err != nil {
			return err
		}
		return t.setPendingOfBlue(n.Blue)
	})
}

// Credentials returns the keys and links of every portal of blue blue,
// ascending by portal, then kind, then identifier. ErrNotFound if the blue is
// not registered.
func (r *Registry) Credentials(blue string) ([]Credential, error) {
	var out []Credential
	err := r.do(false, func(t *tx) error {
		if _, err := t.blue(blue); err != nil {
			return err
		}
		return t.scanAll(`SELECT `+credCols+` FROM credential WHERE name IN (SELECT name FROM name WHERE blue = ?) ORDER BY name, kind, id`,
			[]any{blue}, func(rs *sql.Rows) error {
				c, err := scanCredential(rs)
				out = append(out, c)
				return err
			})
	})
	return out, err
}

// PortalCredentials returns the credentials of one kind of the portal
// name, ascending by identifier. ErrNotFound if the portal is not
// registered.
func (r *Registry) PortalCredentials(name string, kind CredentialKind) ([]Credential, error) {
	var out []Credential
	err := r.do(false, func(t *tx) error {
		if _, err := t.name(name); err != nil {
			return err
		}
		return t.scanAll(`SELECT `+credCols+` FROM credential WHERE name = ? AND kind = ? ORDER BY id`,
			[]any{name, string(kind)}, func(rs *sql.Rows) error {
				c, err := scanCredential(rs)
				out = append(out, c)
				return err
			})
	})
	return out, err
}

// RemoveCredentials deletes the credentials of the portal name whose kind is
// kind and whose identifier is one of ids, or every credential of that kind
// of the portal if ids is nil, and returns how many went. If any went, the
// portal's red becomes pending. ErrNotFound if the portal is not registered,
// or if an identifier in ids is not one of its credentials of that kind; then
// nothing is deleted.
func (r *Registry) RemoveCredentials(name string, kind CredentialKind, ids []string) (int, error) {
	var gone int
	err := r.do(true, func(t *tx) error {
		n, err := t.name(name)
		if err != nil {
			return err
		}
		if ids == nil {
			res, err := t.exec(`DELETE FROM credential WHERE name = ? AND kind = ?`, name, string(kind))
			if err != nil {
				return err
			}
			c, err := res.RowsAffected()
			if err != nil {
				return err
			}
			gone = int(c)
		}
		for _, id := range ids {
			res, err := t.exec(`DELETE FROM credential WHERE name = ? AND kind = ? AND id = ?`, name, string(kind), id)
			if err != nil {
				return err
			}
			if c, err := res.RowsAffected(); err != nil || c != 1 {
				if err != nil {
					return err
				}
				return ErrNotFound
			}
			gone++
		}
		if gone == 0 {
			return nil
		}
		return t.setPendingOfBlue(n.Blue)
	})
	if err != nil {
		return 0, err
	}
	return gone, nil
}

// settleCredentials records, for blue's grant of serial serial, what its
// signing did to the credentials (SPEC §6, "Proposed for phase N"): each link
// in links whose since is 0, or above serial (after the clock was reset), now
// has since serial; each credential in pruned is gone.
func (t *tx) settleCredentials(blue string, serial int64, links, pruned []string) error {
	for _, id := range links {
		if _, err := t.exec(`UPDATE credential SET since = ? WHERE id = ? AND kind = 'link' AND (since = 0 OR since > ?)
			AND name IN (SELECT name FROM name WHERE blue = ?)`, serial, id, serial, blue); err != nil {
			return err
		}
	}
	for _, id := range pruned {
		if _, err := t.exec(`DELETE FROM credential WHERE id = ? AND name IN (SELECT name FROM name WHERE blue = ?)`, id, blue); err != nil {
			return err
		}
	}
	return nil
}
