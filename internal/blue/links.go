package blue

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// linksFile is the file of the state directory that holds what blue keeps
// of links (link.Store's Encode): the record of spent uses and the sessions.
// It holds no token and no cookie value.
const linksFile = "links"

// The files of the state directory that the programs of phase M kept and
// this one does not (SPEC §6, "Proposed for phase N", N-29), each removed at
// start if present, with one log line and no alarm: the keys blue made
// itself (accessKeysFile), the random names' mappings and the requests.
const (
	accessKeysFile = "access-keys"
	mappingsFile   = "mappings"
	requestsFile   = "requests"
)

// oldFiles are those files, each with what the log line names it.
var oldFiles = []struct{ file, what string }{
	{accessKeysFile, "keys"},
	{mappingsFile, "mappings"},
	{requestsFile, "requests"},
}

// errNotSaved is a change to the links that could not be written.
var errNotSaved = errors.New("blue: the links could not be saved")

// random is the source of random bytes for sessions, their cookies and
// their identifiers.
func (p *portal) random() io.Reader {
	if p.cfg.Rand != nil {
		return p.cfg.Rand
	}
	return rand.Reader
}

// startLinks reads the links file at start (SPEC §6, "Proposed for phase
// N", N-30). The record of spent uses it holds is trusted only as far as
// both files vouch for it. links_from is the larger of the memory's and the
// file's, so that losing either file alone keeps it. The file is lost when
// it is missing, of another version, does not read, or has counted fewer
// uses than the memory records it had (it is from an older moment: a copy
// put back). When the file is lost, or when the memory file was missing
// while a stored grant is taken up (blue can then no longer vouch for what
// was spent under it), every link first listed by the grant blue holds, or
// an earlier one, is refused from then on (links_from is raised past that
// grant's serial), or, if blue holds no grant, every link of the first grant
// it accepts. That is written to the memory before anything is served; if it
// cannot be, blue does not start. Then a lost file of another version is
// removed, one that does not read or is older raises the links alarm, and an
// empty file of this version is written in place of a lost one; whatever
// file is in force carries links_from and the count of uses from then on.
func (p *portal) startLinks(memMissing bool) error {
	b, err := p.cfg.State.Read(linksFile, link.MaxState)
	var s *link.Store
	missing, old, unread, older := false, false, false, false
	switch {
	case errors.Is(err, fs.ErrNotExist):
		missing = true
	case err != nil:
		unread = true
	default:
		s, err = link.Decode(b)
		old = errors.Is(err, link.ErrVersion)
		unread = err != nil && !old
		older = s != nil && s.Confirmed() < p.mem.LinksConfirmed
	}
	lost := missing || old || unread || older
	next := p.mem
	if s != nil {
		next.LinksFrom = max(next.LinksFrom, s.LinksFrom())
	}
	if lost || s == nil {
		s = link.NewStore()
	} else {
		p.linksSaved = encodedHash(b)
	}
	if lost || (memMissing && p.accepted != nil) {
		if next.Grant.Serial > 0 {
			next.LinksFrom = max(next.LinksFrom, next.Grant.Serial+1)
		} else {
			next.LinksLost = true
		}
	}
	if next != p.mem {
		if err := p.persist(next, p.floor); err != nil {
			return errMemoryWrite
		}
		p.mem = next
	}
	s.RaiseLinksFrom(next.LinksFrom)
	s.RaiseConfirmed(next.LinksConfirmed)
	p.links = s
	switch {
	case old:
		if err := p.cfg.State.Remove(linksFile); err != nil {
			p.log.Warn("the links file of an older version could not be removed")
		}
		p.log.Info("links of an older version removed", "links_from", next.LinksFrom)
	case unread:
		p.log.Warn("the links file is not valid; links listed before the next grant are refused", "links_from", next.LinksFrom)
		p.alarmLinks(linksUnread, "")
	case older:
		p.log.Warn("the links file is older than the memory records; links listed before the next grant are refused", "links_from", next.LinksFrom)
		p.alarmLinks(linksUnread, "")
	case missing:
		p.log.Info("no links file; links listed before the next grant are refused", "links_from", next.LinksFrom)
	case memMissing && p.accepted != nil:
		p.log.Warn("no memory file; links listed before the next grant are refused", "links_from", next.LinksFrom)
	}
	p.lmu.Lock()
	err = p.saveLinksLocked()
	p.lmu.Unlock()
	if err != nil {
		p.log.Warn("links not saved", "reason", "could not be saved")
	}
	return nil
}

// removeOldFiles removes each of oldFiles that is present (N-29), with one
// log line for each: removed, or could not be removed. Nothing reads them
// first, and nothing is raised: a file that stays is tried again at the
// next start.
func (p *portal) removeOldFiles() {
	for _, f := range oldFiles {
		if _, err := p.cfg.State.Read(f.file, 1); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := p.cfg.State.Remove(f.file); err != nil {
			p.log.Warn("a file of an older version could not be removed", "file", f.what)
			continue
		}
		p.log.Info("a file of an older version removed", "file", f.what)
	}
}

// encodedHash is the hash of a store's saved form, by which blue knows
// whether what it holds differs from what it last saved.
func encodedHash(b []byte) [sha256.Size]byte { return sha256.Sum256(b) }

// change is a making change (a use counted): f is applied to a copy of the
// store, the copy is saved, and only if it was saved is it put in force
// (link.Store's rule: such a change that could not be saved never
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
// link that the grant last taken up does not list, or whose uses are all
// counted. The caller holds lmu.
func (p *portal) forgetPagesLocked() {
	x := p.creds.Load()
	for h := range p.pages {
		if x == nil || x.listed[h] == nil || p.links.Used(h) >= x.listed[h].Uses {
			delete(p.pages, h)
		}
	}
}

// forgetPages is forgetPagesLocked for a caller that does not hold lmu: a
// grant taken up may list fewer links.
func (p *portal) forgetPages() {
	p.lmu.Lock()
	p.forgetPagesLocked()
	p.lmu.Unlock()
}

// pageShown records that the confirmation page of the link whose token
// hashes to h was served at at, by the data path's steady clock.
func (p *portal) pageShown(h link.Hash, at time.Time) {
	p.lmu.Lock()
	defer p.lmu.Unlock()
	if x := p.creds.Load(); x != nil && x.listed[h] != nil {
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

// endLinks is an ending change (a sign-out, the endings of a grant): f ends
// what it ends in the store in force, and says which sessions it ended and
// whether it changed anything; the store is then saved. Unlike a making
// change, an ending is in force at once whether or not it could be saved
// (SPEC §6, "Before phase B is built", item 9): blue logs and raises its
// alarm when it could not, since a restart would bring back what was ended.
// Then, with lmu let go, every connection that carried a request of an
// ended session is closed at once, but spare (which may be nil): the one
// carrying the request that asked for the change.
func (p *portal) endLinks(f func(s *link.Store) ([]link.ID, bool), spare *tls.Conn) (ended []link.ID, found, saved bool) {
	p.lmu.Lock()
	ended, found = f(p.links)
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

// closeEnded closes at once what the sessions in ended had open, logs how
// many ended, and tells the report that the counts changed.
func (p *portal) closeEnded(ended []link.ID) {
	if len(ended) == 0 {
		return
	}
	p.log.Info("sessions ended", "reason", "the grant no longer keeps them", "sessions", len(ended))
	p.closeSessions(ended, nil)
	p.nudgeReport()
}

// endUnservedLinks is the same rule at start: every session that the grant
// last accepted (the stored one) does not keep is ended, so that a links
// file and a grant that do not belong together give nothing (SPEC §6,
// "Proposed for phase N", V-7). It is an ending like a sign-out: in force
// whether or not it is saved, and alarmed if it is not.
func (p *portal) endUnservedLinks() {
	keep := p.indexFor(p.accepted).served
	ended, _, saved := p.endLinks(func(s *link.Store) ([]link.ID, bool) {
		ended := s.EndOthers(keep)
		return ended, len(ended) > 0
	}, nil)
	if len(ended) > 0 {
		p.log.Info("sessions ended: the stored grant does not keep them", "sessions", len(ended), "saved", saved)
	}
}

// window is what bounds every link under g, the grant in force (nil for
// none): links_from from the memory, g's credentials_until, and whether g
// is not recorded (SPEC §6, "Proposed for phase N", V-6).
func (p *portal) window(g *grant.Grant) link.Window {
	p.mu.Lock()
	w := link.Window{LinksFrom: p.mem.LinksFrom, Unsaved: p.unsaved != nil}
	p.mu.Unlock()
	if g != nil {
		w.CredentialsUntil = g.CredentialsUntil
	}
	return w
}

// checkLink reports whether tok is a usable link of name at now, by the
// grant in force and the record of spent uses (link.Store.Check). It
// changes nothing. Blue's time and the grant are read before lmu is taken.
func (p *portal) checkLink(name names.Name, tok link.Token, now time.Time) (*link.Listed, link.Unusable) {
	g := p.inForce()
	l, w := p.indexFor(g).listing(name, tok), p.window(g)
	p.lmu.Lock()
	defer p.lmu.Unlock()
	return l, p.links.Check(tok, l, w, now)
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
// change. An unusable link changes nothing; one refused because the record
// of spent uses is full raises the links alarm. A change that could not be
// made or saved did not happen (errNotSaved, link.ErrRandom,
// link.ErrSessionsFull).
//
// A usable link whose confirmation page blue last served less than wait
// before at (the data path's steady time), or has not served since it
// started, is not confirmed (errTooSoon, with link.Usable), and the page is
// recorded as served at at: the caller serves it. Judged under lmu with the
// rest, so that a link spent meanwhile is reported spent.
func (p *portal) confirmLink(name names.Name, tok link.Token, now time.Time, old string, hasOld bool, at time.Time, wait time.Duration) (confirmed, link.Unusable, error) {
	for {
		g := p.inForce()
		l, w := p.indexFor(g).listing(name, tok), p.window(g)
		c, u, count, err := p.confirmLocked(name, tok, g, l, w, now, old, hasOld, at, wait)
		if errors.Is(err, errGrantChanged) {
			// Another grant was put in force meanwhile: the link is judged
			// again, by it.
			continue
		}
		if u == link.Full {
			p.log.Warn("link not confirmed: the record of spent uses is full", "name", name.String())
			p.alarmLinks(linksFull, "")
		}
		if err != nil || c.cookie == "" {
			return c, u, err
		}
		// The memory records how many uses the links file has counted before
		// the cookie is sent, so that a links file from an older moment is
		// known at start (startLinks). A use whose count cannot be recorded
		// stays counted, and its session's cookie is never sent.
		if err := p.update(func(m *memory) { m.LinksConfirmed = max(m.LinksConfirmed, count) }); err != nil {
			return confirmed{}, link.Usable, errNotSaved
		}
		return c, u, nil
	}
}

// errGrantChanged ends a confirmation that found, once it held lmu, another
// grant in force than the one its link was looked up in.
var errGrantChanged = errors.New("blue: the grant in force changed")

// confirmLocked is confirmLink under lmu. g is the grant in force by which
// l and w were found: if another is in force once lmu is held, nothing is
// done (errGrantChanged), since rememberGrant puts a grant in force, and
// ends the sessions it does not keep, under lmu. It returns as well how many
// uses the store has counted after a use counted.
func (p *portal) confirmLocked(name names.Name, tok link.Token, g *grant.Grant, l *link.Listed, w link.Window, now time.Time, old string, hasOld bool, at time.Time, wait time.Duration) (confirmed, link.Unusable, int64, error) {
	p.lmu.Lock()
	defer p.lmu.Unlock()
	if g != nil && p.grant.Load() != g {
		return confirmed{}, link.Usable, 0, errGrantChanged
	}
	// A token that cannot be used costs no copy of the store.
	if u := p.links.Check(tok, l, w, now); u != link.Usable {
		return confirmed{}, u, 0, nil
	}
	h := tok.Hash()
	if shown, ok := p.pages[h]; !ok || at.Sub(shown) < wait {
		p.pages[h] = at
		return confirmed{}, link.Usable, 0, errTooSoon
	}
	var was link.Session
	replacing := false
	if hasOld {
		was, replacing = p.links.Lookup(name, old, now)
	}
	var c confirmed
	u := link.Usable
	err := p.change(func(next *link.Store) error {
		var err error
		// The new session first: nothing is ended to make room for it.
		c.sess, c.cookie, u, err = next.Confirm(name, tok, l, w, now, p.random())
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
		return confirmed{}, u, 0, nil
	}
	if err != nil {
		return confirmed{}, link.Usable, 0, err
	}
	return c, link.Usable, p.links.Confirmed(), nil
}

// errNotUsable ends a change whose link turned out not usable.
var errNotUsable = errors.New("blue: link not usable")

// errTooSoon is a confirmation that came too soon after its link's page.
var errTooSoon = errors.New("blue: link confirmed too soon after its page")

// session returns the live session of name whose cookie has value, if the
// grant in force keeps it at now (credIndex.keeps), and records its use in
// memory; the periodic pass saves it (linksLoop). A session the grant does
// not keep, past credentials_until among them, is no session: what is
// answered without one is answered (SPEC §6, "Proposed for phase N", V-7).
func (p *portal) session(name names.Name, value string, now time.Time) (link.Session, bool) {
	x := p.indexFor(p.inForce())
	p.lmu.Lock()
	defer p.lmu.Unlock()
	s, ok := p.links.Lookup(name, value, now)
	if !ok || !x.keeps(s, now.Unix()) {
		return link.Session{}, false
	}
	p.links.Touch(s.ID, now)
	return s, true
}

// sessionLive reports whether name has a live session whose cookie has
// value, which the grant in force keeps at now. It changes nothing.
func (p *portal) sessionLive(name names.Name, value string, now time.Time) bool {
	x := p.indexFor(p.inForce())
	p.lmu.Lock()
	defer p.lmu.Unlock()
	s, ok := p.links.Lookup(name, value, now)
	return ok && x.keeps(s, now.Unix())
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

// linkUses is the report's row for each link x lists (SPEC §6, "Proposed
// for phase N", N-12), ascending by identifier: the uses its record holds,
// and its sessions live at now.
func (p *portal) linkUses(x *credIndex, now time.Time) []grant.LinkUse {
	out := []grant.LinkUse{}
	if x == nil || len(x.listed) == 0 {
		return out
	}
	p.lmu.Lock()
	live := p.links.LiveByLink(now)
	for h, l := range x.listed {
		out = append(out, grant.LinkUse{
			ID:       l.ID,
			Used:     min(p.links.Used(h), grant.MaxLinkUses),
			Sessions: min(live[link.ID(l.ID)], grant.MaxSessionsPerName),
		})
	}
	p.lmu.Unlock()
	slices.SortFunc(out, func(a, b grant.LinkUse) int { return strings.Compare(a.ID, b.ID) })
	return out
}
