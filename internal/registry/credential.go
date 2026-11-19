package registry

import (
	"crypto/sha256"
	"database/sql"
	"errors"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/signed"
)

// CredentialKind says whether a credential is a key or a link.
type CredentialKind string

const (
	// CredentialKey is a key: a program's way in to a restricted portal, sent
	// as a bearer token.
	CredentialKey CredentialKind = "key"
	// CredentialLink is a magic link to a restricted portal.
	CredentialLink CredentialKind = "link"
)

// Credential is a key or a link of a portal, as the admin made or was given
// it (SPEC §6, "Proposed for phase O"). The registry holds its tagged hash,
// never its secret: a secret portalgun made is shown once, when it is made,
// and kept nowhere.
type Credential struct {
	// ID is 16 random bytes as 32 lower-case hex digits, unique in the
	// registry.
	ID string
	// Name is the portal's full name.
	Name string
	Kind CredentialKind
	// Hash is the tagged hash of the secret as a grant lists it (key.Hash.Text
	// or link.Hash.Text): a key's is unique for its machine, a link's in the
	// registry.
	Hash string
	// Made is when the admin made it, Unix seconds.
	Made int64
	// Expires is when it ends, Unix seconds; 0 for a key that has no end.
	Expires int64
	// Payload is a link's, told to the service with every request of its
	// sessions (grant.ValidPayload); a key has none (O-14).
	Payload string
	// Since is, for a link, the serial of the first grant that listed it; 0
	// until a grant has. Always 0 for a key.
	Since int64
	// Uses, Session and Idle are a link's (grant.Link); 0 for a key.
	Uses          int
	Session, Idle int64
	// Minted is true for a key portalgun made (key generate) and false for one
	// the application made (key add); always false for a link (O-6).
	Minted bool
}

// KeyTaken is the refusal of a key whose hash the registry holds already
// (SPEC §6, "Proposed for phase O", O-12). It names the identifier the key
// has and its portal, from the registry, which is the admin's own; its text
// is fixed and holds neither. It wraps ErrExists.
type KeyTaken struct {
	ID   string // the identifier of the key registered
	Name string // its portal
}

func (e *KeyTaken) Error() string { return ErrExists.Error() + ": this key is registered" }

// Unwrap makes a KeyTaken an ErrExists.
func (e *KeyTaken) Unwrap() error { return ErrExists }

// ErrKeyOtherMachine is the refusal of a key whose hash a portal of another
// machine lists: that machine sees the key in clear, and could use it here.
// It is an ErrExists.
var ErrKeyOtherMachine = exists("this key is listed on a portal of another machine")

// The rules of a credential's own values (CheckCredential).
const (
	ruleCredID      = "a credential's identifier is 32 lower-case hex digits"
	ruleCredHash    = "a credential's hash is base64url of 32 bytes"
	ruleCredKind    = "a credential is a key or a link"
	ruleCredPayload = "a link's payload is at most 128 bytes of printable ASCII, not beginning or ending with a space"
	ruleCredKey     = "a key has an expiry of 0 or after it was made, and no payload, uses, session, idle or since"
	ruleCredLink    = "a link expires after it was made and at most seven days after, has 1 to 10 uses, a session of up to seven days and an idle time up to its session, since 0, and is not minted"
	ruleCredAccess  = "a key or a link is made for a restricted portal"
	ruleCredActive  = "a key or a link is made for an active portal"
	ruleCredKeys    = "a machine holds at most 2000 keys"
	ruleCredLinks   = "a portal holds at most 16 links"
	ruleCredPool    = "a machine holds at most 300 links"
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
// bytes in its one spelling; a time made above zero; a key with Expires 0
// or after Made, no payload and no link field; a link with a payload by
// grant.ValidPayload, Expires after Made and at most grant.CredentialWindow
// after it, Uses 1 to grant.MaxLinkUses, Session 1 to grant.MaxLinkSession,
// Idle 1 to Session, Since 0 and Minted false. It returns nil or ErrInvalid
// wrapped with a fixed text, never any part of c. It is pure.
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
	switch c.Kind {
	case CredentialKey:
		if c.Expires != 0 && c.Expires <= c.Made || c.Payload != "" || c.Uses != 0 || c.Session != 0 || c.Idle != 0 || c.Since != 0 {
			return invalid(ruleCredKey)
		}
	case CredentialLink:
		if !grant.ValidPayload(c.Payload) {
			return invalid(ruleCredPayload)
		}
		if c.Expires <= c.Made || c.Expires-c.Made > grant.CredentialWindow ||
			c.Uses < 1 || c.Uses > grant.MaxLinkUses ||
			c.Session < 1 || c.Session > grant.MaxLinkSession ||
			c.Idle < 1 || c.Idle > c.Session || c.Since != 0 || c.Minted {
			return invalid(ruleCredLink)
		}
	default:
		return invalid(ruleCredKind)
	}
	return nil
}

const credCols = `id, name, kind, hash, made, expires, payload, since, uses, session, idle, minted`

func scanCredential(s scanner) (Credential, error) {
	var c Credential
	var kind string
	var minted int
	err := s.Scan(&c.ID, &c.Name, &kind, &c.Hash, &c.Made, &c.Expires, &c.Payload, &c.Since, &c.Uses, &c.Session, &c.Idle, &minted)
	c.Kind, c.Minted = CredentialKind(kind), minted != 0
	return c, err
}

// AddCredential records a new key or link of the portal c.Name. The
// portal's red becomes pending.
//
// Refused, with nothing changed: ErrInvalid for values CheckCredential
// refuses, a portal that is not active, a portal that is not restricted
// (O-9), a key when the machine's portals hold grant.MaxKeys keys already,
// a link when the portal holds grant.MaxLinksPerPortal links or the
// machine's portals grant.MaxLinks links already (keys and links counted
// apart, O-11); ErrNotFound if the portal is not registered; a *KeyTaken,
// which is ErrExists, naming the key registered, if c is a key whose hash
// is a key's already on the same machine (O-12); ErrKeyOtherMachine if it is
// a key's on a portal of another machine; ErrExists if the identifier is
// registered, or a link's hash is.
func (r *Registry) AddCredential(c Credential) error {
	if err := CheckCredential(c); err != nil {
		return err
	}
	return r.do(true, func(t *tx) error {
		n, err := t.name(c.Name)
		if err != nil {
			return err
		}
		if n.Kind == KindWildcard || n.Kind == KindWildPortal || !n.Access.Restricted() {
			return invalid(ruleCredAccess)
		}
		if n.State != StateActive {
			return invalid(ruleCredActive)
		}
		var mine, pool int
		if err := t.row(`SELECT count(*) FROM credential WHERE name = ? AND kind = ?`, c.Name, string(c.Kind)).Scan(&mine); err != nil {
			return err
		}
		if err := t.row(`SELECT count(*) FROM credential WHERE kind = ? AND name IN (SELECT name FROM name WHERE blue = ?)`,
			string(c.Kind), n.Blue).Scan(&pool); err != nil {
			return err
		}
		switch {
		case c.Kind == CredentialKey && pool >= grant.MaxKeys:
			return invalid(ruleCredKeys)
		case c.Kind == CredentialLink && mine >= grant.MaxLinksPerPortal:
			return invalid(ruleCredLinks)
		case c.Kind == CredentialLink && pool >= grant.MaxLinks:
			return invalid(ruleCredPool)
		}
		if ok, err := t.has(`SELECT 1 FROM credential WHERE id = ?`, c.ID); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this identifier is registered")
		}
		if c.Kind == CredentialKey {
			var taken KeyTaken
			err := t.row(`SELECT id, name FROM credential WHERE kind = 'key' AND hash = ?
				AND name IN (SELECT name FROM name WHERE blue = ?)`, c.Hash, n.Blue).Scan(&taken.ID, &taken.Name)
			if err == nil {
				return &taken
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if ok, err := t.has(`SELECT 1 FROM credential WHERE kind = 'key' AND hash = ?
				AND name IN (SELECT name FROM name WHERE blue != ?)`, c.Hash, n.Blue); err != nil || ok {
				if err != nil {
					return err
				}
				return ErrKeyOtherMachine
			}
		} else if ok, err := t.has(`SELECT 1 FROM credential WHERE hash = ?`, c.Hash); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this hash is registered")
		}
		minted := 0
		if c.Minted {
			minted = 1
		}
		if _, err := t.exec(`INSERT INTO credential(`+credCols+`) VALUES(?,?,?,?,?,?,?,0,?,?,?,?)`,
			c.ID, c.Name, string(c.Kind), c.Hash, c.Made, c.Expires, c.Payload, c.Uses, c.Session, c.Idle, minted); err != nil {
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
