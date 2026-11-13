package blue

import (
	"crypto/rand"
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

// linksFile is the file of the state directory that holds the portal's
// links and sessions (link.Store's Encode). It holds no token and no
// cookie value.
const linksFile = "links"

// The account file (SPEC §6, "A name's account").
const (
	accountFilePath = "/etc/passwd"
	maxAccountFile  = 1 << 20
)

// The errors of NewLink. Their texts are fixed and hold nothing a caller
// sent.
var (
	// ErrLinkNotAllowed: the caller may not make links for that name, for
	// a reason it is not entitled to know.
	ErrLinkNotAllowed = errors.New("blue: this account may not make links for that name")
	// ErrNotLinkName: the name is not a link name of the grant in force.
	// Given only to root and blue's own account.
	ErrNotLinkName = errors.New("blue: not a link name in force")
	// ErrLinkNotSaved: the link could not be saved, and so was not made.
	ErrLinkNotSaved = errors.New("blue: the link could not be saved")
)

// errNotSaved is a change to the links that could not be written, and so
// did not happen.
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

// NewLink makes a link with the defaults of SPEC §6 for name, at the
// request of the account numbered caller, as the kernel reported it. Who
// may is the rule of mayMakeLink: root, blue's own account, and the name's
// account while its number still belongs to its name in the account file.
// Root and blue's own account learn that a name is not a link name in
// force (ErrNotLinkName); every other refusal is ErrLinkNotAllowed,
// whatever its reason. The link is saved before it is returned; if it
// cannot be, it was not made (ErrLinkNotSaved).
func (b *Blue) NewLink(caller uint32, name names.Name) (LinkMade, error) {
	return b.impl.newLink(caller, name)
}

// linkVerdict is the answer of mayMakeLink.
type linkVerdict int

const (
	// linkAllowed: the caller may make a link for the name.
	linkAllowed linkVerdict = iota
	// linkNotLinkName: root or blue's own account asked for a name that is
	// not a link name in force.
	linkNotLinkName
	// linkNotAllowed: anyone else may not, whatever the reason.
	linkNotAllowed
	// linkAccountMoved: the caller has the number the grant gives the
	// name's account, but the account file does not give that number to
	// that name alone. Refused as linkNotAllowed, and logged.
	linkAccountMoved
)

// mayMakeLink is the rule of who may make a link for n (SPEC §6, "A name's
// account"): g is the grant last accepted and now blue's time, in seconds;
// caller is the account number the kernel reported and self blue's own;
// accounts returns the machine's account file, and is called only when the
// rule needs it.
//
// The name must be a static link entry of a grant in force. Then root and
// blue's own account may; and the name's account may, if the entry has
// one, the caller's number is its number, and the account file holds that
// number under that name and no other (accountHolds). Root and blue's own
// account are told when the name is not a link name in force; anyone else
// gets one answer for every refusal (SPEC §6: "an account asking about a
// name it does not own is told only that it may not").
func mayMakeLink(g *grant.Grant, now int64, n names.Name, caller, self uint32, accounts func() []byte) (linkVerdict, *grant.Entry) {
	privileged := caller == 0 || caller == self
	var e *grant.Entry
	if g != nil && now < g.Expires {
		if x, ok := lookupServed(g, n); ok && x.Mode == grant.ModeLink {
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
	case e.Account == nil || e.Account.UID != caller:
		return linkNotAllowed, e
	case !accountHolds(accounts(), e.Account.Name, caller):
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
	read := p.cfg.AccountFile
	if read == nil {
		read = readAccountFile
	}
	b, err := read()
	if err != nil {
		p.log.Warn("the account file cannot be read; no name's account is recognised")
		return nil
	}
	return b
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
// store. A file that cannot be read or does not decode is logged, and blue
// starts with no links; the file is left as it is until the first change
// that is saved replaces it.
func (p *portal) loadLinks() *link.Store {
	b, err := p.cfg.State.Read(linksFile, link.MaxState)
	if errors.Is(err, fs.ErrNotExist) {
		return link.NewStore()
	}
	if err != nil {
		p.log.Warn("the links file cannot be read; starting with no links")
		return link.NewStore()
	}
	s, err := link.Decode(b)
	if err != nil {
		p.log.Warn("the links file is not valid; starting with no links")
		return link.NewStore()
	}
	return s
}

// change applies f to a copy of the store and saves the copy; only if it
// was saved is it put in force (link.Store's rule: a change that could not
// be saved never happened). The caller holds lmu.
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
	return nil
}

func (p *portal) newLink(caller uint32, name names.Name) (LinkMade, error) {
	now := p.timeNow()
	moved := func(e *grant.Entry) {
		// The alarm for this is a later step; for now the log says it.
		p.log.Warn("link refused: the name's account does not hold its number in the account file",
			"name", e.Name, "account", e.Account.Name, "uid", e.Account.UID)
	}
	v, e := mayMakeLink(p.grant.Load(), now.Unix(), name, caller, p.selfUID(), p.accountFile)
	switch v {
	case linkNotLinkName:
		return LinkMade{}, ErrNotLinkName
	case linkNotAllowed:
		return LinkMade{}, ErrLinkNotAllowed
	case linkAccountMoved:
		moved(e)
		return LinkMade{}, ErrLinkNotAllowed
	}
	var tok link.Token
	var l link.Link
	p.lmu.Lock()
	err := p.change(func(next *link.Store) error {
		var err error
		tok, l, err = next.NewLink(name, link.DefaultOptions(), now, p.random())
		return err
	})
	p.lmu.Unlock()
	if err != nil {
		reason := "could not be saved"
		if errors.Is(err, link.ErrRandom) {
			reason = "no random bytes"
		}
		p.log.Warn("link not made", "name", name.String(), "reason", reason)
		return LinkMade{}, ErrLinkNotSaved
	}
	p.log.Info("link made", "name", name.String(), "link", string(l.ID))
	p.nudgeReport()
	return LinkMade{
		ID:      string(l.ID),
		URL:     "https://" + name.String() + link.Path + "?t=" + tok.Reveal(),
		Expires: l.Expires,
	}, nil
}

// checkLink reports whether tok is a usable link of name at now. It changes
// nothing.
func (p *portal) checkLink(name names.Name, tok link.Token, now time.Time) (link.Link, link.Unusable) {
	p.lmu.Lock()
	defer p.lmu.Unlock()
	return p.links.Check(name, tok, now)
}

// confirmLink counts one use of tok and makes a session, saved before it
// is returned: one confirmation at a time, as lmu is held from the copy to
// the swap. An unusable link changes nothing; a change that could not be
// saved did not happen (errNotSaved, or link.ErrRandom).
func (p *portal) confirmLink(name names.Name, tok link.Token, now time.Time) (link.Session, string, link.Unusable, error) {
	p.lmu.Lock()
	defer p.lmu.Unlock()
	// A token that cannot be used costs no copy of the store.
	if _, u := p.links.Check(name, tok, now); u != link.Usable {
		return link.Session{}, "", u, nil
	}
	var sess link.Session
	var cookie string
	u := link.Usable
	err := p.change(func(next *link.Store) error {
		var err error
		sess, cookie, u, err = next.Confirm(name, tok, now, p.random())
		if err == nil && u != link.Usable {
			err = errNotUsable
		}
		return err
	})
	if errors.Is(err, errNotUsable) {
		return link.Session{}, "", u, nil
	}
	if err != nil {
		return link.Session{}, "", link.Usable, err
	}
	return sess, cookie, link.Usable, nil
}

// errNotUsable ends a change whose link turned out not usable.
var errNotUsable = errors.New("blue: link not usable")

// session returns the live session of name whose cookie has value, and
// records its use, in memory only (saving the activity each minute is a
// later step).
func (p *portal) session(name names.Name, value string, now time.Time) (link.Session, bool) {
	p.lmu.Lock()
	defer p.lmu.Unlock()
	s, ok := p.links.Lookup(name, value, now)
	if !ok {
		return link.Session{}, false
	}
	p.links.Touch(s.ID, now)
	return s, true
}

// The most links and sessions a report may carry for a name (SPEC §10).
// The limits of SPEC §6 that keep a name within them are a later step;
// until then a count beyond them is reported as the limit, so that the
// report stays valid.
const (
	maxReportedLinks    = 256
	maxReportedSessions = 1024
)

// linkCounts returns, for each link name g serves, in ascending order of
// name, how many of its links and sessions are live at now.
func (p *portal) linkCounts(g *grant.Grant, now time.Time) []grant.LinkCount {
	var ns []names.Name
	for _, n := range servedNames(g) {
		if e, ok := lookupServed(g, n); ok && e.Mode == grant.ModeLink {
			ns = append(ns, n)
		}
	}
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
