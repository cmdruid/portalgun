package blue

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// linksFile is the file of the state directory that holds the machine's
// links and sessions (link.Store's Encode). It holds no token and no
// cookie value.
const linksFile = "links"

// The account file (SPEC §6, "A name's account").
const (
	accountFilePath = "/etc/passwd"
	maxAccountFile  = 1 << 20
)

// The errors of NewLink, Links, RevokeLink and RevokeLinks. Their texts are
// fixed and hold nothing a caller sent.
var (
	// ErrLinkNotAllowed: the caller may not manage the links of that name,
	// for a reason it is not entitled to know.
	ErrLinkNotAllowed = errors.New("blue: this account may not manage links for that name")
	// ErrNotLinkName: the name is not a link name of the grant in force.
	// Given only to root and blue's own account.
	ErrNotLinkName = errors.New("blue: not a link name in force")
	// ErrLinkNotSaved: the link could not be saved, and so was not made.
	ErrLinkNotSaved = errors.New("blue: the link could not be saved")
	// ErrLinkOptions: the link's options are beyond what SPEC §6 allows.
	ErrLinkOptions = errors.New("blue: the link's options are not allowed")
	// ErrLinksFull: the name has as many live links as it may.
	ErrLinksFull = errors.New("blue: the name has as many links as it may")
	// ErrNoSuchLink: the name has no link of that identifier. Given only to
	// a caller who may manage the name's links.
	ErrNoSuchLink = errors.New("blue: the name has no link of that identifier")
)

// errNotSaved is a change to the links that could not be written.
var errNotSaved = errors.New("blue: the links could not be saved")

// LinkMade is a link just made. URL holds the token, which blue does not
// keep: it is shown once, to whoever asked.
type LinkMade struct {
	// ID is the link's identifier, 32 lower-case hexadecimal digits.
	ID string
	// URL is the link: https://<name>/.portalgun/link?t=<token>.
	URL string
	// Expires is when the link can no longer be confirmed, by blue's time.
	Expires time.Time
}

// Revoked is what a revocation ended.
type Revoked struct {
	// Sessions is how many sessions ended.
	Sessions int
	// Saved says whether the change was saved. A revocation is in force at
	// once either way (SPEC §6, "Before phase B is built", item 9); one that
	// was not saved would be undone by a restart, and blue raises its alarm.
	Saved bool
}

// NewLink makes a link for name with the options o, as the account
// numbered caller (as the kernel reported it) gave them; the store judges
// them (ErrLinkOptions), and a name with its most live links gets no more
// (ErrLinksFull). Who may is the rule of mayManageLinks, the same for every
// link request: root, blue's own account, and the name's account while its
// number still belongs to its name in the account file. Root and blue's own
// account learn that a name is not a link name in force (ErrNotLinkName);
// every other refusal is ErrLinkNotAllowed, whatever its reason. The link is
// saved before it is returned; if it cannot be, it was not made
// (ErrLinkNotSaved).
func (b *Blue) NewLink(caller uint32, name names.Name, o link.Options) (LinkMade, error) {
	return b.impl.newLink(caller, name, o)
}

// Links returns the live links and sessions of name, to a caller who may
// manage them (NewLink's rule).
func (b *Blue) Links(caller uint32, name names.Name) (link.Listing, error) {
	return b.impl.listLinks(caller, name)
}

// RevokeLink ends the link of name with identifier id and every session it
// made, and closes their connections at once. A caller who may manage the
// name's links (NewLink's rule) is told when the name has no such link
// (ErrNoSuchLink); any other caller is told only that it may not, whether
// the link exists, belongs to another name, or does not exist.
func (b *Blue) RevokeLink(caller uint32, name names.Name, id link.ID) (Revoked, error) {
	return b.impl.revokeLink(caller, name, id)
}

// RevokeLinks ends every link and session of name, as RevokeLink ends one.
func (b *Blue) RevokeLinks(caller uint32, name names.Name) (Revoked, error) {
	return b.impl.revokeLinks(caller, name)
}

// linkVerdict is the answer of mayManageLinks.
type linkVerdict int

const (
	// linkAllowed: the caller may manage the name's links.
	linkAllowed linkVerdict = iota
	// linkNotLinkName: root or blue's own account asked about a name that
	// is not a link name in force.
	linkNotLinkName
	// linkNotAllowed: anyone else may not, whatever the reason.
	linkNotAllowed
	// linkAccountMoved: the caller has the number the grant gives the
	// name's account, but the account file does not give that number to
	// that name alone. Refused as linkNotAllowed, logged and alarmed.
	linkAccountMoved
)

// mayManageLinks is the one rule of who may make, list and revoke the links
// of n (SPEC §6, "A name's account"): g is the grant last accepted and now
// blue's time, in seconds; caller is the account number the kernel reported
// and self blue's own; accounts returns the machine's account file, and is
// called only when the rule needs it; making says that a link is to be
// made, rather than listed or revoked.
//
// The name must be a static or fixed link entry of g, and, to make a link, g must be
// in force at now. Listing and revoking go by g whatever its expiry: the
// links of a name whose grant has expired come back with a fresh grant of
// the same entry, so their owner must be able to see and end them
// meanwhile. Then root and
// blue's own account may; and the name's account may, if the entry has
// one, the caller's number is its number, and the account file holds that
// number under that name and no other (accountHolds). Root and blue's own
// account are told when the name is not a link name in force; anyone else
// gets one answer for every refusal (SPEC §6: "an account asking about a
// name it does not own is told only that it may not").
func mayManageLinks(g *grant.Grant, now int64, n names.Name, caller, self uint32, accounts func() []byte, making bool) (linkVerdict, *grant.Entry) {
	return mayManageWay(g, now, n, caller, self, accounts, making, grant.Mode.HasLink)
}

// mayManageWay is mayManageLinks for the names whose mode has the way in
// way (grant.Mode.HasLink for links, grant.Mode.HasKey for keys): one rule of
// who may make, list and revoke the credentials of a name, whichever they
// are. It is a pure function.
func mayManageWay(g *grant.Grant, now int64, n names.Name, caller, self uint32, accounts func() []byte, making bool, way func(grant.Mode) bool) (linkVerdict, *grant.Entry) {
	privileged := caller == 0 || caller == self
	var e *grant.Entry
	if g != nil && (!making || now < g.Expires) {
		if x, ok := lookupServed(g, n); ok && way(x.Mode) {
			e = x
		}
	}
	switch {
	case e == nil && privileged:
		return linkNotLinkName, nil
	case e == nil:
		return linkNotAllowed, nil
	case privileged:
		return linkAllowed, e
	}
	// The name's account (grant.Grant.Owner): a static entry's own, an
	// unlisted portal's own when it has one, else the wildcard's for a fixed
	// name under it. The wildcard's account is refused another account's
	// unlisted portal with the answer for a name that is not there.
	owner := g.Owner(e)
	switch {
	case owner == nil || owner.UID != caller:
		return linkNotAllowed, e
	case !accountHolds(accounts(), owner.Name, caller):
		return linkAccountMoved, e
	}
	return linkAllowed, e
}

// accountHolds reports whether the account file passwd has exactly one
// entry named name, that entry's number is uid, and no other entry carries
// uid (SPEC §6: blue goes by the number the kernel reports, and only while
// that number still belongs to that name on the machine). Entries are lines
// name:password:uid:…; a line with fewer than three fields, or whose number
// is not plain decimal digits fitting 32 bits, is ignored.
func accountHolds(passwd []byte, name string, uid uint32) bool {
	if name == "" {
		return false
	}
	named, numbered, match := 0, 0, false
	for line := range strings.SplitSeq(string(passwd), "\n") {
		f := strings.SplitN(line, ":", 4)
		if len(f) < 3 {
			continue
		}
		n, ok := plainUint32(f[2])
		if !ok {
			continue
		}
		if f[0] == name {
			named++
			match = n == uid
		}
		if n == uid {
			numbered++
		}
	}
	return named == 1 && numbered == 1 && match
}

// accountNamed is accountHolds the other way: the name of the one entry of
// the account file passwd that carries uid, if exactly one entry carries it
// and that entry's name appears once (so that accountHolds(passwd, name,
// uid) holds). Lines are read as accountHolds reads them.
func accountNamed(passwd []byte, uid uint32) (string, bool) {
	name, found := "", 0
	for line := range strings.SplitSeq(string(passwd), "\n") {
		f := strings.SplitN(line, ":", 4)
		if len(f) < 3 {
			continue
		}
		if n, ok := plainUint32(f[2]); ok && n == uid {
			name = f[0]
			found++
		}
	}
	if found != 1 || !accountHolds(passwd, name, uid) {
		return "", false
	}
	return name, true
}

// plainUint32 reads s as decimal digits alone, no sign, space or other
// byte, fitting 32 bits.
func plainUint32(s string) (uint32, bool) {
	if s == "" || len(s) > 10 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

// readAccountFile reads /etc/passwd, at most maxAccountFile bytes. The
// account file is read as a file, not through os/user, which answers
// differently with and without cgo.
func readAccountFile() ([]byte, error) {
	f, err := os.OpenFile(accountFilePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxAccountFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAccountFile {
		return nil, errors.New("blue: the account file is too large")
	}
	return b, nil
}

// accountFile returns the machine's account file, by Config.AccountFile or
// from /etc/passwd. A file that cannot be read is logged and taken as
// empty, which holds no account.
func (p *portal) accountFile() []byte {
	b, ok := p.readAccounts()
	if !ok {
		p.log.Warn("the account file cannot be read; no name's account is recognised")
		return nil
	}
	return b
}

// readAccounts reads the account file, by Config.AccountFile or from
// /etc/passwd, and says whether it could.
func (p *portal) readAccounts() ([]byte, bool) {
	read := p.cfg.AccountFile
	if read == nil {
		read = readAccountFile
	}
	b, err := read()
	if err != nil {
		return nil, false
	}
	return b, true
}

// selfUID is blue's own account number.
func (p *portal) selfUID() uint32 {
	if p.cfg.UID != nil {
		return p.cfg.UID()
	}
	return uint32(os.Geteuid())
}

// random is the source of random bytes for tokens, cookies and
// identifiers.
func (p *portal) random() io.Reader {
	if p.cfg.Rand != nil {
		return p.cfg.Rand
	}
	return rand.Reader
}

// loadLinks reads the links file at start. A missing file is an empty
// store. A file that cannot be read or does not decode is logged, the alarm
// is raised, and blue starts with no links; the file is left as it is until
// the first change that is saved replaces it.
func (p *portal) loadLinks() *link.Store {
	b, err := p.cfg.State.Read(linksFile, link.MaxState)
	if errors.Is(err, fs.ErrNotExist) {
		return link.NewStore()
	}
	if err != nil {
		p.log.Warn("the links file cannot be read; starting with no links")
		p.alarmLinks(linksUnread, "")
		return link.NewStore()
	}
	s, err := link.Decode(b)
	if err != nil {
		p.log.Warn("the links file is not valid; starting with no links")
		p.alarmLinks(linksUnread, "")
		return link.NewStore()
	}
	return s
}

// encodedHash is the hash of a store's saved form, by which blue knows
// whether what it holds differs from what it last saved.
func encodedHash(b []byte) [sha256.Size]byte { return sha256.Sum256(b) }

// change is a making change (a link made, a use counted): f is applied to a
// copy of the store, the copy is saved, and only if it was saved is it put
// in force (link.Store's rule: such a change that could not be saved never
// happened). The caller holds lmu.
func (p *portal) change(f func(next *link.Store) error) error {
	next := p.links.Clone()
	if err := f(next); err != nil {
		return err
	}
	data, err := next.Encode()
	if err != nil {
		return errNotSaved
	}
	if err := p.write(linksFile, data); err != nil {
		return errNotSaved
	}
	p.links = next
	p.linksSaved = encodedHash(data)
	p.forgetPagesLocked()
	return nil
}

// forgetPagesLocked forgets when the confirmation page was served of every
// link the store no longer holds with a use left. The caller holds lmu.
func (p *portal) forgetPagesLocked() {
	for h := range p.pages {
		if !p.links.Holds(h) {
			delete(p.pages, h)
		}
	}
}

// pageShown records that the confirmation page of the link whose token
// hashes to h was served at at, by the data path's steady clock.
func (p *portal) pageShown(h link.Hash, at time.Time) {
	p.lmu.Lock()
	defer p.lmu.Unlock()
	if p.links.Holds(h) {
		p.pages[h] = at
	}
}

// saveLinksLocked writes the store in force, if it differs from what was
// last saved. The caller holds lmu.
func (p *portal) saveLinksLocked() error {
	data, err := p.links.Encode()
	if err != nil {
		return errNotSaved
	}
	h := encodedHash(data)
	if h == p.linksSaved {
		return nil
	}
	if err := p.write(linksFile, data); err != nil {
		return errNotSaved
	}
	p.linksSaved = h
	return nil
}

// endLinks is an ending change (a revocation, a sign-out): f ends what it
// ends in the store in force, and says which sessions it ended and whether
// it changed anything; the store is then saved. Unlike a making change, an
// ending is in force at once whether or not it could be saved (SPEC §6,
// "Before phase B is built", item 9): blue logs and raises its alarm when it
// could not, since a restart would bring back what was ended. Then, with
// lmu let go, every connection that carried a request of an ended session
// is closed at once, but spare (which may be nil): the one carrying the
// request that asked for the change.
func (p *portal) endLinks(f func(s *link.Store) ([]link.ID, bool), spare *tls.Conn) (ended []link.ID, found, saved bool) {
	p.lmu.Lock()
	ended, found = f(p.links)
	p.forgetPagesLocked()
	saved = true
	if found {
		saved = p.saveLinksLocked() == nil
	}
	p.lmu.Unlock()
	if len(ended) > 0 {
		p.closeSessions(ended, spare)
	}
	if found {
		p.nudgeReport()
	}
	if !saved {
		p.log.Warn("links change not saved; it is in force until blue restarts")
		p.alarmLinks(linksUnsaved, "")
	}
	return ended, found, saved
}

// mayManage applies mayManageLinks to the grant last accepted at blue's time
// now and turns its verdict into the request's error; allowed, it returns
// the name's entry. A name's account whose number has moved is logged, and
// alarmed once for the name until a new grant is accepted. The caller holds
// judge, under which the grant last accepted changes.
func (p *portal) mayManage(caller uint32, name names.Name, now time.Time, making bool) (*grant.Entry, error) {
	v, e := mayManageLinks(p.accepted, now.Unix(), name, caller, p.selfUID(), p.accountFile, making)
	switch v {
	case linkNotLinkName:
		return nil, ErrNotLinkName
	case linkNotAllowed:
		return nil, ErrLinkNotAllowed
	case linkAccountMoved:
		owner := p.accepted.Owner(e)
		p.log.Warn("link refused: the name's account does not hold its number in the account file",
			"name", e.Name, "account", owner.Name, "uid", owner.UID)
		p.alarmAccountMoved(e.Name)
		return nil, ErrLinkNotAllowed
	}
	return e, nil
}

func (p *portal) newLink(caller uint32, name names.Name, o link.Options) (LinkMade, error) {
	// Under judge, so that no link is made between a grant's endings of the
	// name's links and its being put in force (acceptGrant): one judged by
	// the old grant would outlive the change.
	p.judge.Lock()
	defer p.judge.Unlock()
	now := p.timeNow()
	e, err := p.mayManage(caller, name, now, true)
	if err != nil {
		return LinkMade{}, err
	}
	var tok link.Token
	var l link.Link
	p.lmu.Lock()
	err = p.change(func(next *link.Store) error {
		var err error
		tok, l, err = next.NewLink(name, entryOf(p.accepted, e), o, now, p.random())
		return err
	})
	p.lmu.Unlock()
	if err != nil {
		var reason string
		var out error
		switch {
		case errors.Is(err, link.ErrOptions):
			reason, out = "options not allowed", ErrLinkOptions
		case errors.Is(err, link.ErrLinksFull):
			reason, out = "too many links", ErrLinksFull
		case errors.Is(err, link.ErrRandom):
			reason, out = "no random bytes", ErrLinkNotSaved
		default:
			reason, out = "could not be saved", ErrLinkNotSaved
		}
		p.log.Warn("link not made", "name", name.String(), "reason", reason)
		if errors.Is(err, errNotSaved) {
			p.alarmLinks(linksUnsaved, "")
		}
		return LinkMade{}, out
	}
	p.log.Info("link made", "name", name.String(), "link", string(l.ID))
	p.nudgeReport()
	return LinkMade{
		ID:      string(l.ID),
		URL:     "https://" + name.String() + link.Path + "?t=" + tok.Reveal(),
		Expires: l.Expires,
	}, nil
}

func (p *portal) listLinks(caller uint32, name names.Name) (link.Listing, error) {
	p.judge.Lock()
	defer p.judge.Unlock()
	now := p.timeNow()
	if _, err := p.mayManage(caller, name, now, false); err != nil {
		return link.Listing{}, err
	}
	p.lmu.Lock()
	defer p.lmu.Unlock()
	return p.links.List(name, now), nil
}

func (p *portal) revokeLink(caller uint32, name names.Name, id link.ID) (Revoked, error) {
	p.judge.Lock()
	defer p.judge.Unlock()
	if _, err := p.mayManage(caller, name, p.timeNow(), false); err != nil {
		return Revoked{}, err
	}
	if !id.Valid() {
		return Revoked{}, ErrNoSuchLink
	}
	ended, found, saved := p.endLinks(func(s *link.Store) ([]link.ID, bool) { return s.Revoke(name, id) }, nil)
	if !found {
		return Revoked{}, ErrNoSuchLink
	}
	p.log.Info("link revoked", "name", name.String(), "link", string(id), "sessions", len(ended), "saved", saved)
	return Revoked{Sessions: len(ended), Saved: saved}, nil
}

func (p *portal) revokeLinks(caller uint32, name names.Name) (Revoked, error) {
	p.judge.Lock()
	defer p.judge.Unlock()
	if _, err := p.mayManage(caller, name, p.timeNow(), false); err != nil {
		return Revoked{}, err
	}
	ended, _, saved := p.endLinks(func(s *link.Store) ([]link.ID, bool) { return s.RevokeAll(name), true }, nil)
	p.log.Info("links revoked", "name", name.String(), "sessions", len(ended), "saved", saved)
	return Revoked{Sessions: len(ended), Saved: saved}, nil
}

// linkEntryOf returns g's entry for n if it is a static or fixed link entry that blue
// serves, and nil otherwise; a nil grant has none.
func linkEntryOf(g *grant.Grant, n names.Name) *grant.Entry {
	e, ok := lookupServed(g, n)
	if !ok || !e.Mode.HasLink() {
		return nil
	}
	return e
}

// entryOf is the link.Entry of a link entry e of the grant g: its
// generation and its account (grant.Grant.Owner: a static entry's own, an
// unlisted portal's own when it has one, else the wildcard's for a fixed
// name), or none, by name and number. A fixed name's links end when its
// owner changes: the wildcard's account, for a name that has none of its
// own; an unlisted portal that takes as its own the account that was the
// wildcard's keeps them.
func entryOf(g *grant.Grant, e *grant.Entry) link.Entry {
	x := link.Entry{Generation: e.Generation}
	if a := g.Owner(e); a != nil {
		x.Account, x.UID = a.Name, a.UID
	}
	return x
}

// linkEntries is the rule of SPEC §6, "a change to the name ends its
// links", as a table: each name g serves as a static or fixed link entry
// (linkEntryOf), with the entry its links must have been made under to
// live. A link or session of a name not in it, or made under another entry
// (another generation, another account or none), is ended. Nothing in it
// depends on time: a grant that has expired gives the same table, and its
// serial number, its dates and an entry's port do not count. A nil grant
// gives an empty table.
func linkEntries(g *grant.Grant) map[names.Name]link.Entry {
	out := map[names.Name]link.Entry{}
	for _, n := range servedNames(g) {
		if e := linkEntryOf(g, n); e != nil {
			out[n] = entryOf(g, e)
		}
	}
	return out
}

// endChangedLinks ends every link and session that the grant next does
// not keep (linkEntries), and returns the sessions it ended. It is an ending
// (SPEC §6, "Before phase B is built", item 9, as changed by the owner on
// 2026-11-14): in force in memory at once, then saved; if it cannot be
// saved the error is errNotSaved, and linksPass saves it later. A grant
// that ends nothing costs no write. The caller holds judge; lmu is taken
// and let go here.
func (p *portal) endChangedLinks(next *grant.Grant) ([]link.ID, error) {
	keep := linkEntries(next)
	var ended []link.ID
	var gone []names.Name
	var err error
	p.lmu.Lock()
	ended, gone = p.links.EndOthers(keep)
	if len(gone) > 0 {
		p.forgetPagesLocked()
		err = p.saveLinksLocked()
	}
	p.lmu.Unlock()
	for _, n := range gone {
		p.log.Info("links ended: the name's entry changed", "name", n.String())
	}
	return ended, err
}

// closeEnded closes at once what the sessions in ended had open, logs how
// many ended, and tells the report that the counts changed.
func (p *portal) closeEnded(ended []link.ID) {
	if len(ended) == 0 {
		return
	}
	p.log.Info("sessions ended", "reason", "the name's entry changed", "sessions", len(ended))
	p.closeSessions(ended, nil)
	p.nudgeReport()
}

// endUnservedLinks is the same rule at start: every link and session that
// the grant last accepted (the stored one) does not keep (linkEntries) is
// ended, so that a links file and a grant that do not belong together give
// nothing: a file older or newer than the grant, or from before links
// recorded their entry. It is an ending like a revocation: in force whether
// or not it is saved, and alarmed if it is not.
func (p *portal) endUnservedLinks() {
	var gone []names.Name
	_, _, saved := p.endLinks(func(s *link.Store) ([]link.ID, bool) {
		var ended []link.ID
		ended, gone = s.EndOthers(linkEntries(p.accepted))
		return ended, len(gone) > 0
	}, nil)
	for _, n := range gone {
		p.log.Info("links ended: the name is not a link name of the stored grant, or its entry differs", "name", n.String(), "saved", saved)
	}
}

// entryInForce is the entry under which name's links live at this moment:
// that of the grant in force, if it serves name as a static or fixed link entry.
// Blue's time is read here, so the caller holds no lock after mu.
func (p *portal) entryInForce(name names.Name) (link.Entry, bool) {
	g := p.inForce()
	e := linkEntryOf(g, name)
	if e == nil {
		return link.Entry{}, false
	}
	return entryOf(g, e), true
}

// checkLink reports whether tok is a usable link of name at now, made under
// the name's entry in force (link.OtherEntry if it was not: a store not yet
// swept of it gives nothing). It changes nothing.
func (p *portal) checkLink(name names.Name, tok link.Token, now time.Time) (link.Link, link.Unusable) {
	cur, ok := p.entryInForce(name)
	p.lmu.Lock()
	defer p.lmu.Unlock()
	l, u := p.links.Check(name, tok, now)
	if u == link.Usable && (!ok || l.Entry != cur) {
		return link.Link{}, link.OtherEntry
	}
	return l, u
}

// confirmed is what a confirmation made: the new session and its cookie's
// value, and the identifier of the session it replaced, if any.
type confirmed struct {
	sess     link.Session
	cookie   string
	replaced link.ID
}

// confirmLink counts one use of tok and makes a session, saved before it
// is returned: one confirmation at a time, as lmu is held from the copy to
// the swap. If old is the value of the one session cookie the request
// carried (hasOld) and that session is live, it is ended in the same saved
// change. An unusable link changes nothing; a change that could not be made
// or saved did not happen (errNotSaved, link.ErrRandom,
// link.ErrSessionsFull).
//
// A usable link whose confirmation page blue last served less than wait
// before at (the data path's steady time), or has not served since it
// started, is not confirmed (errTooSoon, with link.Usable), and the page is
// recorded as served at at: the caller serves it. Judged under lmu with the
// rest, so that a link spent meanwhile is reported spent.
func (p *portal) confirmLink(name names.Name, tok link.Token, now time.Time, old string, hasOld bool, at time.Time, wait time.Duration) (confirmed, link.Unusable, error) {
	cur, ok := p.entryInForce(name)
	p.lmu.Lock()
	defer p.lmu.Unlock()
	// A token that cannot be used costs no copy of the store. A link made
	// under another entry than the one in force is not usable, and the
	// session it would make would carry that entry.
	l, u := p.links.Check(name, tok, now)
	if u != link.Usable {
		return confirmed{}, u, nil
	}
	if !ok || l.Entry != cur {
		return confirmed{}, link.OtherEntry, nil
	}
	h := tok.Hash()
	if shown, ok := p.pages[h]; !ok || at.Sub(shown) < wait {
		p.pages[h] = at
		return confirmed{}, link.Usable, errTooSoon
	}
	var was link.Session
	replacing := false
	if hasOld {
		was, replacing = p.links.Lookup(name, old, now)
	}
	var c confirmed
	err := p.change(func(next *link.Store) error {
		var err error
		// The new session first: nothing is ended to make room for it.
		c.sess, c.cookie, u, err = next.Confirm(name, tok, now, p.random())
		if err == nil && u != link.Usable {
			err = errNotUsable
		}
		if err == nil && replacing {
			next.End(was.ID)
			c.replaced = was.ID
		}
		return err
	})
	if errors.Is(err, errNotUsable) {
		return confirmed{}, u, nil
	}
	if err != nil {
		return confirmed{}, link.Usable, err
	}
	return c, link.Usable, nil
}

// errNotUsable ends a change whose link turned out not usable.
var errNotUsable = errors.New("blue: link not usable")

// errTooSoon is a confirmation that came too soon after its link's page.
var errTooSoon = errors.New("blue: link confirmed too soon after its page")

// session returns the live session of name whose cookie has value, made
// under the name's entry in force, and records its use in memory; the
// periodic pass saves it (linksLoop).
func (p *portal) session(name names.Name, value string, now time.Time) (link.Session, bool) {
	cur, live := p.entryInForce(name)
	p.lmu.Lock()
	defer p.lmu.Unlock()
	s, ok := p.links.Lookup(name, value, now)
	if !ok || !live || s.Entry != cur {
		return link.Session{}, false
	}
	p.links.Touch(s.ID, now)
	return s, true
}

// sessionLive reports whether name has a live session whose cookie has
// value, made under the name's entry in force. It changes nothing.
func (p *portal) sessionLive(name names.Name, value string, now time.Time) bool {
	cur, live := p.entryInForce(name)
	p.lmu.Lock()
	defer p.lmu.Unlock()
	s, ok := p.links.Lookup(name, value, now)
	return ok && live && s.Entry == cur
}

// endSession ends the live session of name whose cookie has value, if there
// is one (signing out), and closes its connections but spare. It reports
// whether a session was ended.
func (p *portal) endSession(name names.Name, value string, now time.Time, spare *tls.Conn) bool {
	var id link.ID
	_, found, saved := p.endLinks(func(s *link.Store) ([]link.ID, bool) {
		sess, ok := s.Lookup(name, value, now)
		if !ok {
			return nil, false
		}
		s.End(sess.ID)
		id = sess.ID
		return []link.ID{sess.ID}, true
	}, spare)
	if found {
		p.log.Info("session ended", "name", name.String(), "session", string(id), "reason", "signed out", "saved", saved)
	}
	return found
}

// The most links and sessions a report may carry for a name (SPEC §10),
// which the limits of SPEC §6 keep a name within; a count beyond them is
// reported as the limit all the same, so that the report stays valid.
const (
	maxReportedLinks    = 256
	maxReportedSessions = 1024
)

// linkCounts returns, for each protected name g serves (one that takes
// links, keys or both), in ascending order of name, how many of its links,
// sessions and keys are live at now (SPEC §6, K-72, K-76): a name that
// takes keys alone has no link and no session, and one that takes links
// alone no key. Keys are counted under kmu, after lmu is let go.
func (p *portal) linkCounts(g *grant.Grant, now time.Time) []grant.LinkCount {
	var ns []names.Name
	for _, n := range servedNames(g) {
		if e, ok := lookupServed(g, n); ok && (e.Mode.HasLink() || e.Mode.HasKey()) {
			ns = append(ns, n)
		}
	}
	out := p.linkOnlyCounts(ns, now)
	for i := range out {
		n := ns[i]
		if e, ok := lookupServed(g, n); ok && e.Mode.HasKey() {
			out[i].Keys = min(p.keyCount(n, keyEntryOf(g, e), now), grant.MaxKeysPerName)
		}
	}
	return out
}

// linkOnlyCounts returns, for each of ns, in their order once sorted (it
// sorts ns in place), how many of its links and sessions are live at now.
func (p *portal) linkOnlyCounts(ns []names.Name, now time.Time) []grant.LinkCount {
	out := make([]grant.LinkCount, 0, len(ns))
	if len(ns) == 0 {
		return out
	}
	slices.SortFunc(ns, func(a, b names.Name) int { return strings.Compare(a.String(), b.String()) })
	p.lmu.Lock()
	defer p.lmu.Unlock()
	for _, n := range ns {
		l, s := p.links.Counts(n, now)
		out = append(out, grant.LinkCount{Name: n.String(), Links: min(l, maxReportedLinks), Sessions: min(s, maxReportedSessions)})
	}
	return out
}
