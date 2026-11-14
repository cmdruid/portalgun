package blue

import (
	"errors"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/names"
)

// Keys (SPEC §6, "Proposed for phase K"): a program's way in to a name
// whose mode holds key. A key is made, listed and revoked by the name's
// account, root or blue's own account, by the one rule links have
// (mayManageWay); shown once, and kept by blue as its hash alone (package
// key). In this step the keys are kept in memory: they end when blue stops.

// The errors of NewKey, Keys, RevokeKey and RevokeKeys. Their texts are
// fixed and hold nothing a caller sent.
var (
	// ErrKeyNotAllowed: the caller may not manage the keys of that name,
	// for a reason it is not entitled to know.
	ErrKeyNotAllowed = errors.New("blue: this account may not manage keys for that name")
	// ErrNotKeyName: the name is not a name of the grant in force that
	// takes keys. Given only to root and blue's own account.
	ErrNotKeyName = errors.New("blue: not a key name in force")
	// ErrKeyOptions: the key's life or payload is beyond what is allowed:
	// a life longer than the name's longest, not whole seconds or negative,
	// or a payload that is not at most 1024 bytes of printable ASCII.
	ErrKeyOptions = errors.New("blue: the key's options are not allowed")
	// ErrKeysFull: the name has as many live keys as it may.
	ErrKeysFull = errors.New("blue: the name has as many keys as it may")
	// ErrKeyNotMade: there were no random bytes to make the key with.
	ErrKeyNotMade = errors.New("blue: the key could not be made")
	// ErrNoSuchKey: the name has no key of that identifier. Given only to
	// a caller who may manage the name's keys.
	ErrNoSuchKey = errors.New("blue: the name has no key of that identifier")
)

// KeyMade is a key just made. Key is the secret, which blue does not keep:
// it is shown once, to whoever asked.
type KeyMade struct {
	// ID is the key's identifier, 32 lower-case hexadecimal digits: what
	// the service is told with each request (X-Portalgun-Key).
	ID string
	// Key is the key: 43 characters, the first segment of a program's
	// request-target.
	Key string
	// Expires is when the key ends, by blue's time; the zero time for a
	// key that lives until it is revoked.
	Expires time.Time
}

// NewKey makes a key for name, living ttl (0 for the longest life the name
// carries, or until revoked if it carries none) and carrying payload, as
// the account numbered caller (as the kernel reported it) asked. Who may is
// the rule of links (NewLink); the name must be one the grant in force
// serves with a mode that holds key. Root and blue's own account learn that
// a name is not a key name in force (ErrNotKeyName); every other refusal of
// the caller is ErrKeyNotAllowed. Then ErrKeyOptions, ErrKeysFull and
// ErrKeyNotMade.
func (b *Blue) NewKey(caller uint32, name names.Name, ttl time.Duration, payload string) (KeyMade, error) {
	return b.impl.newKey(caller, name, ttl, payload)
}

// Keys returns the keys of name, in ascending order of identifier, to a
// caller who may manage them (NewKey's rule); expired keys may be among
// them until they are removed. No key's secret is ever returned.
func (b *Blue) Keys(caller uint32, name names.Name) ([]key.Key, error) {
	return b.impl.listKeys(caller, name)
}

// RevokeKey ends the key of name with identifier id, at once. A caller who
// may manage the name's keys is told when the name has no such key
// (ErrNoSuchKey); any other is told only that it may not.
func (b *Blue) RevokeKey(caller uint32, name names.Name, id string) error {
	return b.impl.revokeKey(caller, name, id)
}

// RevokeKeys ends every key of name, at once, and returns how many it
// ended.
func (b *Blue) RevokeKeys(caller uint32, name names.Name) (int, error) {
	return b.impl.revokeKeys(caller, name)
}

// mayManageKeys applies mayManageWay, for keys, to the grant last accepted
// at blue's time now and turns its verdict into the request's error;
// allowed, it returns the name's entry. A name's account whose number has
// moved is logged and alarmed as for links. The caller holds judge.
func (p *portal) mayManageKeys(caller uint32, name names.Name, now time.Time, making bool) (*grant.Entry, error) {
	v, e := mayManageWay(p.accepted, now.Unix(), name, caller, p.selfUID(), p.accountFile, making, grant.Mode.HasKey)
	switch v {
	case linkNotLinkName:
		return nil, ErrNotKeyName
	case linkNotAllowed:
		return nil, ErrKeyNotAllowed
	case linkAccountMoved:
		owner := p.accepted.Owner(e)
		p.log.Warn("key refused: the name's account does not hold its number in the account file",
			"name", e.Name, "account", owner.Name, "uid", owner.UID)
		p.alarmAccountMoved(e.Name)
		return nil, ErrKeyNotAllowed
	}
	return e, nil
}

func (p *portal) newKey(caller uint32, name names.Name, ttl time.Duration, payload string) (KeyMade, error) {
	// Under judge, so that no key is made between a grant's endings of the
	// name's keys and its being put in force (acceptGrant).
	p.judge.Lock()
	defer p.judge.Unlock()
	now := p.timeNow()
	e, err := p.mayManageKeys(caller, name, now, true)
	if err != nil {
		return KeyMade{}, err
	}
	maxTTL := time.Duration(e.KeyMaxTTL) * time.Second
	p.kmu.Lock()
	sec, k, err := p.accessKeys.New(name.String(), keyEntryOf(p.accepted, e), ttl, maxTTL, payload, now, p.random())
	p.kmu.Unlock()
	if err != nil {
		var reason string
		var out error
		switch {
		case errors.Is(err, key.ErrOptions):
			reason, out = "options not allowed", ErrKeyOptions
		case errors.Is(err, key.ErrKeysFull):
			reason, out = "too many keys", ErrKeysFull
		default:
			reason, out = "no random bytes", ErrKeyNotMade
		}
		p.log.Warn("key not made", "name", name.String(), "reason", reason)
		return KeyMade{}, out
	}
	p.log.Info("key made", "name", name.String(), "key", k.ID)
	p.nudgeReport()
	m := KeyMade{ID: k.ID, Key: sec.Reveal()}
	if k.Expires != 0 {
		m.Expires = time.Unix(k.Expires, 0)
	}
	return m, nil
}

func (p *portal) listKeys(caller uint32, name names.Name) ([]key.Key, error) {
	p.judge.Lock()
	defer p.judge.Unlock()
	if _, err := p.mayManageKeys(caller, name, p.timeNow(), false); err != nil {
		return nil, err
	}
	p.kmu.Lock()
	defer p.kmu.Unlock()
	return p.accessKeys.List(name.String()), nil
}

func (p *portal) revokeKey(caller uint32, name names.Name, id string) error {
	p.judge.Lock()
	defer p.judge.Unlock()
	if _, err := p.mayManageKeys(caller, name, p.timeNow(), false); err != nil {
		return err
	}
	p.kmu.Lock()
	found := p.accessKeys.Revoke(name.String(), id)
	p.kmu.Unlock()
	if !found {
		return ErrNoSuchKey
	}
	p.log.Info("key revoked", "name", name.String(), "key", id)
	p.nudgeReport()
	return nil
}

func (p *portal) revokeKeys(caller uint32, name names.Name) (int, error) {
	p.judge.Lock()
	defer p.judge.Unlock()
	if _, err := p.mayManageKeys(caller, name, p.timeNow(), false); err != nil {
		return 0, err
	}
	p.kmu.Lock()
	n := p.accessKeys.RevokeAll(name.String())
	p.kmu.Unlock()
	p.log.Info("keys revoked", "name", name.String(), "keys", n)
	if n > 0 {
		p.nudgeReport()
	}
	return n, nil
}

// keyEntries is the rule of SPEC §6 (K-6, K-19), "a change to the entry
// ends its keys", as a table: each name g serves with a mode that holds
// key, with the entry its keys must have been made under to live
// (keyEntryOf). A key of a name not in it, or made under another entry, is
// ended. Nothing in it depends on time. A nil grant gives an empty table.
func keyEntries(g *grant.Grant) map[string]key.Entry {
	out := map[string]key.Entry{}
	for _, n := range servedNames(g) {
		if e, ok := lookupServed(g, n); ok && e.Mode.HasKey() {
			out[n.String()] = keyEntryOf(g, e)
		}
	}
	return out
}

// endChangedKeys ends every key that the grant next does not keep
// (keyEntries), at once. The caller holds judge.
func (p *portal) endChangedKeys(next *grant.Grant) {
	p.kmu.Lock()
	n := p.accessKeys.EndOthers(keyEntries(next))
	p.kmu.Unlock()
	if n > 0 {
		p.log.Info("keys ended: their name's entry changed", "keys", n)
		p.nudgeReport()
	}
}

// checkKey reports whether the key whose hash is h is a live key of name,
// made under current, the entry the request was routed by (dest.keys), at
// now. It changes nothing.
func (p *portal) checkKey(name names.Name, h key.Hash, current key.Entry, now time.Time) (key.Key, bool) {
	p.kmu.Lock()
	defer p.kmu.Unlock()
	return p.accessKeys.Check(name.String(), h, current, now)
}
