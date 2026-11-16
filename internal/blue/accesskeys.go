package blue

import (
	"errors"
	"io/fs"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/names"
)

// Keys (SPEC §6, "Proposed for phase K"): a program's way in to a name
// whose mode holds key. A key is made, listed and revoked by the name's
// account, root or blue's own account, by the one rule links have
// (mayManageWay); shown once, and kept by blue as its hash alone (package
// key). The keys are kept in the state directory, in accessKeysFile,
// written as the links file is: a key is saved before its secret is
// returned (a making change, keysChange), and a revocation is in force at
// once and saved before it is answered (an ending change, endKeys).

// accessKeysFile is the file of the state directory that holds the
// machine's keys (key.Store's Encode): hashes, identifiers, payloads and the
// entries keys were made under; never a key.
const accessKeysFile = "access-keys"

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
	// ErrKeyNotSaved: the key could not be saved, and so was not made.
	ErrKeyNotSaved = errors.New("blue: the key could not be saved")
	// ErrNoSuchKey: the name has no key of that identifier. Given only to
	// a caller who may manage the name's keys.
	ErrNoSuchKey = errors.New("blue: the name has no key of that identifier")
)

// errKeysNotSaved is a change to the keys that could not be written.
var errKeysNotSaved = errors.New("blue: the keys could not be saved")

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
	// Path is the path of the name's route, which follows the key in the
	// address; empty if the entry has no route.
	Path string
}

// KeysRevoked is what a revocation of keys ended.
type KeysRevoked struct {
	// Keys is how many keys ended.
	Keys int
	// Saved says whether the change was saved. A revocation is in force at
	// once either way, as a link's is (Revoked); one that was not saved
	// would be undone by a restart, and blue raises its alarm.
	Saved bool
}

// NewKey makes a key for name, living ttl (0 for the longest life the name
// carries, or until revoked if it carries none) and carrying payload, as
// the account numbered caller (as the kernel reported it) asked. Who may is
// the rule of links (NewLink); the name must be one the grant in force
// serves with a mode that holds key. Root and blue's own account learn that
// a name is not a key name in force (ErrNotKeyName); every other refusal of
// the caller is ErrKeyNotAllowed. Then ErrKeyOptions, ErrKeysFull and
// ErrKeyNotMade. The key is saved before it is returned; if it cannot be,
// it was not made (ErrKeyNotSaved).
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
// (ErrNoSuchKey); any other is told only that it may not. KeysRevoked.Saved
// says whether the ending was saved.
func (b *Blue) RevokeKey(caller uint32, name names.Name, id string) (KeysRevoked, error) {
	return b.impl.revokeKey(caller, name, id)
}

// RevokeKeys ends every key of name, at once, and says how many it ended
// and whether the ending was saved.
func (b *Blue) RevokeKeys(caller uint32, name names.Name) (KeysRevoked, error) {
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
	var sec key.Secret
	var k key.Key
	p.kmu.Lock()
	err = p.keysChange(func(next *key.Store) error {
		var err error
		sec, k, err = next.New(name.String(), keyEntryOf(p.accepted, e), ttl, maxTTL, payload, now, p.random())
		return err
	})
	p.kmu.Unlock()
	if err != nil {
		var reason string
		var out error
		switch {
		case errors.Is(err, key.ErrOptions):
			reason, out = "options not allowed", ErrKeyOptions
		case errors.Is(err, key.ErrKeysFull):
			reason, out = "too many keys", ErrKeysFull
		case errors.Is(err, errKeysNotSaved):
			reason, out = "could not be saved", ErrKeyNotSaved
		default:
			reason, out = "no random bytes", ErrKeyNotMade
		}
		p.log.Warn("key not made", "name", name.String(), "reason", reason)
		if errors.Is(err, errKeysNotSaved) {
			p.alarmKeys(keysUnsaved)
		}
		return KeyMade{}, out
	}
	p.log.Info("key made", "name", name.String(), "key", k.ID)
	p.nudgeReport()
	m := KeyMade{ID: k.ID, Key: sec.Reveal()}
	if e.Route != nil {
		m.Path = e.Route.Path
	}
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

func (p *portal) revokeKey(caller uint32, name names.Name, id string) (KeysRevoked, error) {
	p.judge.Lock()
	defer p.judge.Unlock()
	if _, err := p.mayManageKeys(caller, name, p.timeNow(), false); err != nil {
		return KeysRevoked{}, err
	}
	n, saved := p.endKeys(func(s *key.Store) int {
		if s.Revoke(name.String(), id) {
			return 1
		}
		return 0
	})
	if n == 0 {
		return KeysRevoked{}, ErrNoSuchKey
	}
	// id is an identifier the store held: 32 hexadecimal digits.
	p.log.Info("key revoked", "name", name.String(), "key", id, "saved", saved)
	return KeysRevoked{Keys: 1, Saved: saved}, nil
}

func (p *portal) revokeKeys(caller uint32, name names.Name) (KeysRevoked, error) {
	p.judge.Lock()
	defer p.judge.Unlock()
	if _, err := p.mayManageKeys(caller, name, p.timeNow(), false); err != nil {
		return KeysRevoked{}, err
	}
	n, saved := p.endKeys(func(s *key.Store) int { return s.RevokeAll(name.String()) })
	p.log.Info("keys revoked", "name", name.String(), "keys", n, "saved", saved)
	return KeysRevoked{Keys: n, Saved: saved}, nil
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
// (keyEntries), as endChangedLinks ends links: in force in memory at once,
// then saved; if it cannot be saved the error is errKeysNotSaved, and
// keysPass saves it later. A grant that ends nothing costs no write. The
// caller holds judge; kmu is taken and let go here.
func (p *portal) endChangedKeys(next *grant.Grant) error {
	keep := keyEntries(next)
	var err error
	p.kmu.Lock()
	n := p.accessKeys.EndOthers(keep)
	if n > 0 {
		err = p.saveKeysLocked()
	}
	p.kmu.Unlock()
	if n > 0 {
		p.log.Info("keys ended: their name's entry changed", "keys", n)
		p.nudgeReport()
	}
	return err
}

// endUnservedKeys is the same rule at start: every key that the grant last
// accepted (the stored one) does not keep (keyEntries) is ended, so that a
// keys file and a grant that do not belong together give nothing. It is an
// ending like a revocation: in force whether or not it is saved, and
// alarmed if it is not.
func (p *portal) endUnservedKeys() {
	keep := keyEntries(p.accepted)
	n, saved := p.endKeys(func(s *key.Store) int { return s.EndOthers(keep) })
	if n > 0 {
		p.log.Info("keys ended: the name does not take keys in the stored grant, or its entry differs", "keys", n, "saved", saved)
	}
}

// loadKeys reads the keys file at start, as loadLinks reads the links file.
// A missing file is an empty store. A file that cannot be read or is
// refused by key.Decode is logged, the alarm is raised, and blue starts
// with no keys; the file is left as it is until the first change that is
// saved replaces it.
func (p *portal) loadKeys() *key.Store {
	b, err := p.cfg.State.Read(accessKeysFile, key.MaxState)
	if errors.Is(err, fs.ErrNotExist) {
		return key.NewStore()
	}
	if err != nil {
		p.log.Warn("the keys file cannot be read; starting with no keys")
		p.alarmKeys(keysUnread)
		return key.NewStore()
	}
	s, err := key.Decode(b)
	if err != nil {
		p.log.Warn("the keys file is not valid; starting with no keys")
		p.alarmKeys(keysUnread)
		return key.NewStore()
	}
	return s
}

// keysChange is a making change to the keys (a key made, the endings of a
// grant): f is applied to a copy of the store, the copy is saved, and only
// if it was saved is it put in force: such a change that could not be saved
// never happened. The caller holds kmu.
func (p *portal) keysChange(f func(next *key.Store) error) error {
	next := p.accessKeys.Clone()
	if err := f(next); err != nil {
		return err
	}
	data := next.Encode()
	if err := p.write(accessKeysFile, data); err != nil {
		return errKeysNotSaved
	}
	p.accessKeys = next
	p.keysSaved = encodedHash(data)
	return nil
}

// saveKeysLocked writes the store in force, if it differs from what was
// last saved. The caller holds kmu.
func (p *portal) saveKeysLocked() error {
	data := p.accessKeys.Encode()
	h := encodedHash(data)
	if h == p.keysSaved {
		return nil
	}
	if err := p.write(accessKeysFile, data); err != nil {
		return errKeysNotSaved
	}
	p.keysSaved = h
	return nil
}

// endKeys is an ending change to the keys (a revocation): f ends what it
// ends in the store in force and says how many; the store is then saved.
// As with endLinks, the ending is in force at once whether or not it could
// be saved: blue logs and raises its alarm when it could not, since a
// restart would bring back what was ended. It returns how many keys ended
// and whether the change was saved.
func (p *portal) endKeys(f func(s *key.Store) int) (int, bool) {
	p.kmu.Lock()
	n := f(p.accessKeys)
	saved := true
	if n > 0 {
		saved = p.saveKeysLocked() == nil
	}
	p.kmu.Unlock()
	if n > 0 {
		p.nudgeReport()
	}
	if !saved {
		p.log.Warn("keys change not saved; it is in force until blue restarts")
		p.alarmKeys(keysUnsaved)
	}
	return n, saved
}

// keysPass is the periodic pass over the keys, beside linksPass: it removes
// the keys that have expired at blue's time (key.Store.Prune) and those not
// made under their name's entry in the grant last accepted (keyEntries),
// and saves the store if it differs from what was last saved. It returns
// the save's error. It holds judge, so that the grant last accepted does not
// change under it.
func (p *portal) keysPass() error {
	p.judge.Lock()
	defer p.judge.Unlock()
	keep := keyEntries(p.accepted)
	now := p.timeNow()
	p.kmu.Lock()
	expired := p.accessKeys.Prune(now)
	other := p.accessKeys.EndOthers(keep)
	err := p.saveKeysLocked()
	p.kmu.Unlock()
	if expired > 0 {
		p.log.Info("keys ended", "reason", "expired", "keys", expired)
	}
	if other > 0 {
		p.log.Info("keys ended: their name's entry changed", "keys", other)
	}
	if expired+other > 0 {
		p.nudgeReport()
	}
	return err
}

// finalKeys saves the keys as Run ends, if they differ from what was last
// saved.
func (p *portal) finalKeys() {
	p.kmu.Lock()
	err := p.saveKeysLocked()
	p.kmu.Unlock()
	if err != nil {
		p.log.Warn("keys not saved", "reason", "could not be saved")
	}
}

// keyCount is how many keys of name are live at now and made under current,
// the entry the grant gives the name: those the data path would take.
func (p *portal) keyCount(name names.Name, current key.Entry, now time.Time) int {
	p.kmu.Lock()
	defer p.kmu.Unlock()
	n := 0
	for _, k := range p.accessKeys.List(name.String()) {
		if k.Entry == current && (k.Expires == 0 || now.Unix() < k.Expires) {
			n++
		}
	}
	return n
}

// checkKey reports whether the key whose hash is h is a live key of name,
// made under current, the entry the request was routed by (dest.keys), at
// now. It changes nothing.
func (p *portal) checkKey(name names.Name, h key.Hash, current key.Entry, now time.Time) (key.Key, bool) {
	p.kmu.Lock()
	defer p.kmu.Unlock()
	return p.accessKeys.Check(name.String(), h, current, now)
}
