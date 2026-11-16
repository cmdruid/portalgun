package blue

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/names"
)

// The random names of a wildcard and their mappings (SPEC §5, and §8
// "Standing rules"): a random name is served only while it is mapped to a
// port of the grant's block, by the wildcard's account, and each connection
// to that port is the account's (ownedDialer). A mapping is blue's own state, kept in a file of the
// state directory, saved before the caller is answered.

// mappingsFile is the file of the state directory that holds the mappings.
const mappingsFile = "mappings"

// The mappings file: its one format, and the most bytes it may hold (256
// mappings of about 120 bytes each, with room to spare).
const (
	mappingsFormat  = 1
	maxMappingsFile = 128 << 10
)

// The errors of Map and Unmap. Their texts are fixed and hold nothing a
// caller sent.
var (
	// ErrMapNotAllowed: the caller may not map or unmap that name, for a
	// reason it is not entitled to know.
	ErrMapNotAllowed = errors.New("blue: this account may not map that name")
	// ErrNotRandomName: the name is not a random name of the grant. Told
	// only to the wildcard's account, root and blue's own account.
	ErrNotRandomName = errors.New("blue: not a random name of this portal")
	// ErrPortOutsideBlock: the port is not in the grant's block.
	ErrPortOutsideBlock = errors.New("blue: the port is outside the block")
	// ErrPortOtherName: a static or fixed entry of the grant leads to the
	// port.
	ErrPortOtherName = errors.New("blue: another name leads to that port")
	// ErrMapNotSaved: the change could not be saved. A mapping that cannot
	// be saved was not made; an unmapping that cannot be saved has taken
	// effect all the same, and the alarm is raised.
	ErrMapNotSaved = errors.New("blue: the mapping could not be saved")
)

// The details of the mappings alarm, the word after its kind.
const (
	mappingsUnread  = "unread"  // the mappings file could not be read at start; blue started with none
	mappingsUnsaved = "unsaved" // an ending of a mapping could not be saved
)

// The details of the owner alarm, the word after its kind. ownerWordTaken is
// followed by the name.
const (
	ownerWordTaken   = "taken"   // another account accepted a connection to a name's port, or a mapping's account changed
	ownerWordUnknown = "unknown" // the kernel could not be asked, or the account file read, to know whose a connection is
)

// mapping is one random name mapped to a port, with the account that mapped
// it, by name and number (SPEC §8: a mapping records its owner by name and
// number).
type mapping struct {
	name  names.Name
	port  int
	owner grant.Account
}

// serveExtra is what blue serves beyond what the grant says: the random
// names mapped. Once published it is never changed: a change is a new one.
type serveExtra struct {
	mapped map[names.Name]mapping
	// accountsUnread says the account file could not be read at its last
	// look (accountsLook), or has not been looked at yet in this run: no
	// random name is served (view.lookup), since whether its mapping's
	// account still holds its number is not known, and none is ended
	// (standing rule 7).
	accountsUnread bool
}

// view is what blue serves at one moment: the grant in force and what is
// served beyond it.
type view struct {
	g *grant.Grant
	x *serveExtra
}

// grantView is a view of g alone: no random name mapped, no name held.
func grantView(g *grant.Grant) view { return view{g: g} }

// currentView is what blue serves now.
func (p *portal) currentView() view {
	return view{g: p.inForce(), x: p.extra.Load()}
}

// dest is where a served name leads: the grant's entry that covers it, the
// port or the socket's name (exactly one is set), the access mode, and the
// owner, if it has one: the account whose service alone may take the name's
// connections (ownedDialer, socketDialer), as it was when the name was
// looked up. A request is judged by the owner it was routed by, never by a
// grant or mapping read again later; and, on a name that takes keys, by the
// entry its keys must have been made under (keyEntryOf), as it was then.
type dest struct {
	e      *grant.Entry
	port   int
	socket string
	mode   grant.Mode
	owner  uint32
	owned  bool
	keys   key.Entry
}

// lookup is the rule of what blue serves: a static or fixed entry of the
// grant (lookupServed), with the entry's owner (grant.Grant.Owner) if it
// has one; and a random name of the grant while it is mapped by a mapping
// the grant keeps (mappingKept), always open, with the mapping's owner,
// unless the account file could not be read at its last look
// (serveExtra.accountsUnread); nothing without a grant.
func (v view) lookup(n names.Name) (dest, bool) {
	if v.g == nil {
		return dest{}, false
	}
	if e, ok := lookupServed(v.g, n); ok {
		d := dest{e: e, port: e.Port, socket: e.Socket, mode: e.Mode}
		if a := v.g.Owner(e); a != nil {
			d.owner, d.owned = a.UID, true
		}
		if e.Mode.HasKey() {
			d.keys = keyEntryOf(v.g, e)
		}
		return d, true
	}
	e, ok := v.g.Lookup(n)
	if !ok || e.Kind != grant.KindRandom || v.x == nil || v.x.accountsUnread {
		return dest{}, false
	}
	m, ok := v.x.mapped[n]
	if !ok || !mappingKept(v.g, m) {
		return dest{}, false
	}
	return dest{e: e, port: m.port, mode: grant.ModeOpen, owner: m.owner.UID, owned: true}, true
}

// mappedList returns the mappings in ascending order of name.
func (x *serveExtra) mappedList() []mapping {
	if x == nil {
		return nil
	}
	out := slices.Collect(maps.Values(x.mapped))
	slices.SortFunc(out, func(a, b mapping) int { return strings.Compare(a.name.String(), b.name.String()) })
	return out
}

// mapTarget is the rule of where a random name may be mapped (SPEC §5, §8):
// n must be a random name of g (errors in the order of the checks:
// ErrNotRandomName), port must be in g's block (ErrPortOutsideBlock), and
// no static or fixed entry of g may lead to port (ErrPortOtherName: standing
// rule 1, never onto another name's destination; the grant's validation
// already keeps such ports out of a block). It is a pure function.
func mapTarget(g *grant.Grant, n names.Name, port int) error {
	e, ok := g.Lookup(n)
	if !ok || e.Kind != grant.KindRandom {
		return ErrNotRandomName
	}
	if port < e.FirstPort || port > e.LastPort {
		return ErrPortOutsideBlock
	}
	for i := range g.Entries {
		x := &g.Entries[i]
		if (x.Kind == grant.KindStatic || x.Kind == grant.KindFixed) && x.Port == port {
			return ErrPortOtherName
		}
	}
	return nil
}

// mappingKept is the rule of SPEC §8 for a mapping under a grant: g holds
// the wildcard, with the very account (name and number) that the mapping
// records as its owner; the name is one of g's random names; and the port
// is still one it may be mapped to (mapTarget). A mapping g does not keep
// ends. It is a pure function.
func mappingKept(g *grant.Grant, m mapping) bool {
	if g == nil || g.Wildcard == "" || g.WildcardAccount == nil || *g.WildcardAccount != m.owner {
		return false
	}
	return mapTarget(g, m.name, m.port) == nil
}

// mapVerdict is the answer of mayMap.
type mapVerdict int

const (
	// mapAllowed: the caller may.
	mapAllowed mapVerdict = iota
	// mapNotAllowed: the caller may not, whatever the reason.
	mapNotAllowed
	// mapAccountMoved: the caller has the number the grant gives the
	// wildcard's account, but the account file does not give that number to
	// that name alone. Refused as mapNotAllowed, logged and alarmed.
	mapAccountMoved
)

// mayMap is the rule of who may map a random name of g (SPEC §8: map is the
// port's owner's, and only the wildcard's account maps its random names):
// the wildcard's account, as g names it, while the account file passwd
// gives its number to its name alone (accountHolds). Root and blue's own
// account (self) may not, nor anyone else. Whether the caller's service
// accepts connections on the port is judged apart (ownedDialer). It is a pure
// function.
func mayMap(g *grant.Grant, caller, self uint32, passwd []byte) mapVerdict {
	if caller == 0 || caller == self || g == nil || g.WildcardAccount == nil || g.WildcardAccount.UID != caller {
		return mapNotAllowed
	}
	if !accountHolds(passwd, g.WildcardAccount.Name, caller) {
		return mapAccountMoved
	}
	return mapAllowed
}

// mayUnmap is the rule of who may unmap: root and blue's own account, and
// whoever may map (mayMap). It is a pure function.
func mayUnmap(g *grant.Grant, caller, self uint32, passwd []byte) mapVerdict {
	if caller == 0 || caller == self {
		return mapAllowed
	}
	return mayMap(g, caller, self, passwd)
}

// Map maps the random name to port, as the account numbered caller (as the
// kernel reported it) asked (SPEC §5, §8). The mapping takes effect at once:
// the wildcard's certificate already covers the name. It is saved before Map
// returns; one that cannot be saved was not made (ErrMapNotSaved). Refused,
// in this order:
//
//   - a caller that is not the wildcard's account of the grant in force, or
//     whose number the account file no longer gives to that account's name
//     alone, and root and blue's own account (ErrMapNotAllowed: one answer
//     for every reason);
//   - a name that is not a random name of the grant (ErrNotRandomName);
//   - a port outside the grant's block (ErrPortOutsideBlock);
//   - a port a static or fixed entry leads to (ErrPortOtherName);
//   - a port whose connection the caller's service does not accept
//     (ErrPortNotYours: ownedDialer, as for register).
//
// A random name already mapped is mapped again to port. Several random names
// may be mapped to one port. A report follows at once.
func (b *Blue) Map(caller uint32, name names.Name, port int) error {
	return b.impl.mapName(caller, name, port)
}

// Unmap ends the mapping of the random name: the caller's, if it may map
// (Map's rule, without the port), or anyone's if the caller is root or
// blue's own account. Every connection on the name is closed at once. A
// random name not mapped is unmapped already. An unmapping that cannot be
// saved has taken effect all the same; the alarm is raised and Unmap
// returns ErrMapNotSaved. A report follows at once.
func (b *Blue) Unmap(caller uint32, name names.Name) error {
	return b.impl.unmapName(caller, name)
}

// mapCheck is Map's whole judgement of the caller, the name and the port
// against the grant in force, but the port's owner. The caller holds judge.
func (p *portal) mapCheck(caller uint32, n names.Name, port int, passwd []byte) (grant.Account, string, error) {
	g := p.inForce()
	switch mayMap(g, caller, p.selfUID(), passwd) {
	case mapAccountMoved:
		if s, ok := grantWildcard(g); ok {
			p.alarmAccountMoved(s.name.String())
		}
		return grant.Account{}, "account moved", ErrMapNotAllowed
	case mapNotAllowed:
		return grant.Account{}, "not allowed", ErrMapNotAllowed
	}
	switch err := mapTarget(g, n, port); {
	case errors.Is(err, ErrNotRandomName):
		return grant.Account{}, "not a random name", err
	case errors.Is(err, ErrPortOutsideBlock):
		return grant.Account{}, "port outside the block", err
	case errors.Is(err, ErrPortOtherName):
		return grant.Account{}, "port leads to another name", err
	}
	return *g.WildcardAccount, "", nil
}

func (p *portal) mapName(caller uint32, n names.Name, port int) error {
	refuse := func(reason string, err error) error {
		p.log.Warn("map refused", "uid", caller, "name", n.String(), "port", port, "reason", reason)
		return err
	}
	// The account file is read, and the port judged, with no lock held, as
	// register does; what judge protects, the grant, is looked at under it
	// before the port, so that the refusals keep their order, and again
	// after it.
	passwd := p.accountFile()
	p.judge.Lock()
	_, why, err := p.mapCheck(caller, n, port, passwd)
	p.judge.Unlock()
	if err != nil {
		return refuse(why, err)
	}
	if ok, reason := p.portYours(port, caller); !ok {
		return refuse(reason, ErrPortNotYours)
	}
	p.judge.Lock()
	owner, why, err := p.mapCheck(caller, n, port, passwd)
	if err != nil {
		p.judge.Unlock()
		return refuse(why, err)
	}
	p.mmu.Lock()
	cur := p.extra.Load()
	next := cur.clone()
	next.mapped[n] = mapping{name: n, port: port, owner: owner}
	err = p.saveMappingsLocked(next)
	if err == nil {
		p.extra.Store(next)
	}
	p.mmu.Unlock()
	p.judge.Unlock()
	if err != nil {
		return refuse("could not be saved", ErrMapNotSaved)
	}
	p.log.Info("random name mapped", "name", n.String(), "port", port, "account", owner.Name, "uid", owner.UID)
	// A name mapped again to another port: its connections to the old one
	// are closed.
	p.sweepConns()
	p.nudgeReport()
	return nil
}

func (p *portal) unmapName(caller uint32, n names.Name) error {
	refuse := func(reason string, err error) error {
		p.log.Warn("unmap refused", "uid", caller, "name", n.String(), "reason", reason)
		return err
	}
	passwd := p.accountFile()
	p.judge.Lock()
	// The grant last accepted, whatever its expiry: the owner of a mapping
	// can end it while the grant is overdue.
	g := p.accepted
	switch mayUnmap(g, caller, p.selfUID(), passwd) {
	case mapAccountMoved:
		p.judge.Unlock()
		if s, ok := grantWildcard(g); ok {
			p.alarmAccountMoved(s.name.String())
		}
		return refuse("account moved", ErrMapNotAllowed)
	case mapNotAllowed:
		p.judge.Unlock()
		return refuse("not allowed", ErrMapNotAllowed)
	}
	p.mmu.Lock()
	cur := p.extra.Load()
	_, mapped := cur.mapped[n]
	if !mapped {
		p.mmu.Unlock()
		p.judge.Unlock()
		if e, ok := g.Lookup(n); !ok || e.Kind != grant.KindRandom {
			return refuse("not a random name", ErrNotRandomName)
		}
		return nil
	}
	next := cur.clone()
	delete(next.mapped, n)
	// An ending takes effect whether or not it is saved.
	p.extra.Store(next)
	err := p.saveMappingsLocked(next)
	p.mmu.Unlock()
	p.judge.Unlock()
	p.log.Info("random name unmapped", "name", n.String(), "uid", caller, "saved", err == nil)
	p.sweepConns()
	p.nudgeReport()
	if err != nil {
		p.log.Warn("mappings not saved", "reason", "could not be saved")
		p.alarmMappings(mappingsUnsaved)
		return ErrMapNotSaved
	}
	return nil
}

// endMappings ends every mapping that g does not keep (mappingKept): the
// random name is gone, or the wildcard, or its account is another, or the
// block no longer holds the port. An ending takes effect whether or not it
// is saved; one that cannot be saved raises the alarm. It returns the
// mappings ended. The caller holds judge, and closes the connections of
// what ended (sweepConns).
func (p *portal) endMappings(g *grant.Grant, why string) []mapping {
	p.mmu.Lock()
	cur := p.extra.Load()
	var gone []mapping
	for _, m := range cur.mappedList() {
		if !mappingKept(g, m) {
			gone = append(gone, m)
		}
	}
	if len(gone) == 0 {
		p.mmu.Unlock()
		return nil
	}
	next := cur.clone()
	for _, m := range gone {
		delete(next.mapped, m.name)
	}
	p.extra.Store(next)
	err := p.saveMappingsLocked(next)
	p.mmu.Unlock()
	for _, m := range gone {
		p.log.Info("mapping ended", "name", m.name.String(), "port", m.port, "reason", why, "saved", err == nil)
	}
	if err != nil {
		p.log.Warn("mappings not saved", "reason", "could not be saved")
		p.alarmMappings(mappingsUnsaved)
	}
	p.nudgeReport()
	return gone
}

// clone returns a copy of x that may be changed; a nil x gives an empty
// one.
func (x *serveExtra) clone() *serveExtra {
	out := &serveExtra{mapped: map[names.Name]mapping{}}
	if x != nil {
		maps.Copy(out.mapped, x.mapped)
		out.accountsUnread = x.accountsUnread
	}
	return out
}

// errMappingsNotSaved is a change to the mappings that could not be
// written.
var errMappingsNotSaved = errors.New("blue: the mappings could not be saved")

// saveMappingsLocked writes x's mappings as the mappings file, if they
// differ from what was last saved. The caller holds mmu.
func (p *portal) saveMappingsLocked(x *serveExtra) error {
	data, err := encodeMappings(x.mappedList())
	if err != nil {
		return errMappingsNotSaved
	}
	h := encodedHash(data)
	if h == p.mappingsSaved {
		return nil
	}
	if err := p.write(mappingsFile, data); err != nil {
		return errMappingsNotSaved
	}
	p.mappingsSaved = h
	return nil
}

// loadMappings reads the mappings file at start. A missing file is no
// mappings. A file that cannot be read or does not decode is logged, the
// alarm is raised ("mappings unread"), and blue starts with none; the file
// is left as it is until the first change that is saved replaces it. Then
// the mappings the stored grant does not keep are ended. No random name is
// served until the account file has been looked at (accountsLook), which
// Run does before it serves.
func (p *portal) loadMappings() {
	x := &serveExtra{mapped: map[names.Name]mapping{}, accountsUnread: true}
	b, err := p.cfg.State.Read(mappingsFile, maxMappingsFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		p.log.Warn("the mappings file cannot be read; starting with no mappings")
		p.alarmMappings(mappingsUnread)
	default:
		ms, derr := decodeMappings(b)
		if derr != nil {
			p.log.Warn("the mappings file is not valid; starting with no mappings")
			p.alarmMappings(mappingsUnread)
			break
		}
		for _, m := range ms {
			x.mapped[m.name] = m
		}
		p.mappingsSaved = encodedHash(b)
	}
	p.extra.Store(x)
	p.judge.Lock()
	p.endMappings(p.accepted, "the stored grant does not keep it")
	p.judge.Unlock()
}

// mappingsDoc is the mappings file: its format, and each mapping in
// ascending order of name.
type mappingsDoc struct {
	Format   int             `json:"format"`
	Mappings []mappingRecord `json:"mappings"`
}

type mappingRecord struct {
	Name  string        `json:"name"`
	Port  int           `json:"port"`
	Owner grant.Account `json:"owner"`
}

// errMappingsFile is a mappings file that is not in its one form. It holds
// nothing of the file.
var errMappingsFile = errors.New("blue: the mappings file is not valid")

// encodeMappings writes ms, in ascending order of name, as the mappings
// file.
func encodeMappings(ms []mapping) ([]byte, error) {
	doc := mappingsDoc{Format: mappingsFormat, Mappings: []mappingRecord{}}
	for _, m := range ms {
		doc.Mappings = append(doc.Mappings, mappingRecord{Name: m.name.String(), Port: m.port, Owner: m.owner})
	}
	slices.SortFunc(doc.Mappings, func(a, b mappingRecord) int { return strings.Compare(a.Name, b.Name) })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, errMappingsFile
	}
	return buf.Bytes(), nil
}

// decodeMappings reads a mappings file, accepting it only in its one form:
// at most maxMappingsFile bytes; the format mappingsFormat; at most
// grant.MaxRandomNames mappings in strictly ascending order of name; each
// name valid in its one spelling, each port in grant.MinBlockPort to
// grant.MaxBlockPort, each owner an account that can own a name; and byte
// for byte what encodeMappings writes. It is a pure function.
func decodeMappings(b []byte) ([]mapping, error) {
	if len(b) > maxMappingsFile {
		return nil, errMappingsFile
	}
	var doc mappingsDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, errMappingsFile
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errMappingsFile
	}
	if doc.Format != mappingsFormat || doc.Mappings == nil || len(doc.Mappings) > grant.MaxRandomNames {
		return nil, errMappingsFile
	}
	out := make([]mapping, 0, len(doc.Mappings))
	for i, r := range doc.Mappings {
		n, err := names.Parse(r.Name)
		if err != nil || n.String() != r.Name || (i > 0 && r.Name <= doc.Mappings[i-1].Name) {
			return nil, errMappingsFile
		}
		if r.Port < grant.MinBlockPort || r.Port > grant.MaxBlockPort || !validOwner(r.Owner) {
			return nil, errMappingsFile
		}
		out = append(out, mapping{name: n, port: r.Port, owner: r.Owner})
	}
	again, err := encodeMappings(out)
	if err != nil || !bytes.Equal(again, b) {
		return nil, errMappingsFile
	}
	return out, nil
}

// validOwner reports whether a can be a mapping's owner: grant's rule of an
// account, and a name that is neither "root" nor "nobody".
func validOwner(a grant.Account) bool {
	return grant.ValidAccount(a) == nil && a.Name != "root" && a.Name != "nobody"
}
