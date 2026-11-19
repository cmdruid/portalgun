package registry

import (
	"database/sql"
	"errors"
	"net/url"
	"strings"
)

// The errors of Release, beside ErrExists for a name that is registered.
var (
	// ErrNotHeldBack: the name has no hold-back to end: it was never held
	// back, or it was released and is free already.
	ErrNotHeldBack = errors.New("registry: the name is not held back")
	// ErrReleased: the name was released and is not free yet; Release
	// without accept changes nothing.
	ErrReleased = errors.New("registry: the name is released already")
	// ErrBeforeHolding: the caller's time is before the start or the end of
	// the name's newest holding, as a clock set back would give.
	ErrBeforeHolding = errors.New("registry: the time is before the name's last holding")
	// ErrSocketsOnly: a portal that leads to a port was refused on a machine
	// set up without --allow-ports (SPEC §6, "Proposed for phase P", D-6).
	ErrSocketsOnly = errors.New("registry: this machine takes sockets only; it was set up without --allow-ports")
)

// CAAReuse is how old a CAA lookup an authority may rely on (SPEC §5,
// "Proposed for phase P", P-A4): eight hours, in seconds.
const CAAReuse = 8 * 3600

const day = 86400

// notBeforeSlack is added to the Baseline Requirements' bound, in seconds:
// 48 hours. The Baseline Requirements' certificate profile is recalled to
// allow a notBefore "within 48 hours of the certificate signing operation",
// so a certificate signed at t could run until t + 48 hours + the cap. That
// recollection was not checked against the text here: this is a margin in
// the conservative direction, not a cited rule.
const notBeforeSlack = 48 * 3600

// letsEncryptMaxLifetime is the longest certificate Let's Encrypt
// production issues on any profile it offers, in seconds: 90 days.
const letsEncryptMaxLifetime = 90 * day

// authorityKind is how FreeFrom treats a holding's issuer.
type authorityKind int

const (
	// authorityOther is bound only by the Baseline Requirements.
	authorityOther authorityKind = iota
	// authorityStaging issues certificates no browser trusts.
	authorityStaging
	// authorityLetsEncrypt is Let's Encrypt production.
	authorityLetsEncrypt
)

// letsEncryptAuthority is Let's Encrypt's own name for itself in CAA
// records, the authority both its directories answer to.
const letsEncryptAuthority = "letsencrypt.org"

// letsEncryptHosts is the build's table of Let's Encrypt's account hosts,
// one row per directory. An issuer is of a row's kind only when its
// authority is letsEncryptAuthority as well.
var letsEncryptHosts = []struct {
	host string
	kind authorityKind
}{
	{"acme-staging-v02.api.letsencrypt.org", authorityStaging},
	{"acme-v02.api.letsencrypt.org", authorityLetsEncrypt},
}

// KnownAuthorityHost reports whether host is the host of a directory in the
// build's table of known authorities (Let's Encrypt's production and
// staging), spelled exactly so. The admin lists only such hosts in a
// grant's authorities: a machine's pairing string chooses its account
// addresses, and so must not choose what the gateway's relay of stage (iii)
// would dial (stage (ii) review, finding 8).
func KnownAuthorityHost(host string) bool {
	for _, h := range letsEncryptHosts {
		if host == h.host {
			return true
		}
	}
	return false
}

// Issuer is the authority and the account a holding's CAA record named,
// as the admin published it: "<Authority>; accounturi=<Account>". An empty
// Authority is one no longer known.
type Issuer struct {
	Authority, Account string
}

// kindOf classes an issuer by the authority the record named and its
// account together. It is Let's Encrypt production or staging only when the
// authority is exactly letsEncryptAuthority and the account is an https
// address with no user and no port whose host is exactly that directory's,
// as letsEncryptHosts spells it; anything else, another authority, an
// unknown one, or a mismatch between the two, is authorityOther.
//
// Why a staging holding costs no wait: its record names only
// letsencrypt.org, so every other authority must refuse (RFC 8659); Let's
// Encrypt production enforces accounturi (RFC 8657), and no production
// account has a staging address, so it refuses too. Only the staging
// directory can issue under that record, and its certificates chain to no
// root a browser trusts. That Let's Encrypt enforces accounturi is its
// policy, which the admin does not check (SPEC §8).
func kindOf(is Issuer) authorityKind {
	if is.Authority != letsEncryptAuthority {
		return authorityOther
	}
	u, err := url.Parse(is.Account)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return authorityOther
	}
	for _, h := range letsEncryptHosts {
		if u.Host == h.host {
			return h.kind
		}
	}
	return authorityOther
}

// brCapSteps are the dates, Unix seconds at 00:00 UTC, from which the
// Baseline Requirements' cap on a certificate's validity steps down, and the
// cap in force from each, in seconds. Before the first, the cap is
// brCapBefore.
var brCapSteps = []struct{ from, cap int64 }{
	{1773532800, 200 * day}, // 2026-03-15
	{1805068800, 100 * day}, // 2027-03-15
	{1868227200, 47 * day},  // 2029-03-15
}

const brCapBefore = 398 * day

// brCap is the longest validity the Baseline Requirements allow a
// certificate issued at t.
func brCap(t int64) int64 {
	c := int64(brCapBefore)
	for _, s := range brCapSteps {
		if t >= s.from {
			c = s.cap
		}
	}
	return c
}

// brLatestEnd is the latest end of a certificate issued at any time in
// [from, to] under the cap in force at its issuance: the larger of to plus
// the cap at to and, for each date the cap steps down inside that span, the
// moment before it plus the cap before it.
func brLatestEnd(from, to int64) int64 {
	end := to + brCap(to)
	for _, s := range brCapSteps {
		if s.from > from && s.from <= to {
			end = max(end, s.from-1+brCap(s.from-1))
		}
	}
	return end
}

// Span is one holding of a name as FreeFrom reads it: the issuers that
// could have had certificates issued for the name during it, and when it
// began. Its window for issuance ends at the release, whenever it closed.
type Span struct {
	Issuers []Issuer
	From    int64
}

// FreeFrom is the time from which a name released at at is free (SPEC §5,
// "Proposed for phase P", P-A4): the end of the longest certificate any
// issuer of any holding of the name could have had issued for it. Every
// holding's window runs from its start to CAAReuse after at, not to its own
// close: its CAA record may have stayed published, and only the admin's
// lookup at at shows that no record lets an authority issue, which an
// authority may rely on for CAAReuse. So the name is free from the longest
// wait among all holdings' issuers, counted from at: a Let's Encrypt
// staging issuer (kindOf) none; a Let's Encrypt production one 90 days
// after at plus CAAReuse; any other, an unknown one included, the Baseline
// Requirements' bound by issuance date over the holding's window, with
// notBeforeSlack. A holding
// with no issuers counts as one unknown issuer, and no holdings as one
// unknown holding from at. It is pure.
func FreeFrom(spans []Span, at int64) int64 {
	if len(spans) == 0 {
		spans = []Span{{From: at}}
	}
	last := at + CAAReuse
	free := at
	for _, sp := range spans {
		issuers := sp.Issuers
		if len(issuers) == 0 {
			issuers = []Issuer{{}}
		}
		for _, is := range issuers {
			switch kindOf(is) {
			case authorityStaging:
			case authorityLetsEncrypt:
				free = max(free, last+letsEncryptMaxLifetime)
			default:
				free = max(free, brLatestEnd(sp.From, last)+notBeforeSlack)
			}
		}
	}
	return free
}

// Held is one held-back name (SPEC §5 "Held back").
type Held struct {
	Name string
	// PortalKey is the machine key of its last holder, the one key it is not
	// held back from.
	PortalKey string
	// Released is true once Release ran for it; FreeAt is then the time
	// from which any machine may have it.
	Released bool
	FreeAt   int64
}

// FreeBy reports whether the name is free at time at: released, and at is
// not before its free time.
func (h Held) FreeBy(at int64) bool { return h.Released && at >= h.FreeAt }

// HeldBack returns every held-back name, released or not, ascending by name.
func (r *Registry) HeldBack() ([]Held, error) {
	var out []Held
	err := r.do(false, func(t *tx) error {
		return t.scanAll(`SELECT name, portal_key, released, released_at FROM held_back ORDER BY name`, nil,
			func(rs *sql.Rows) error {
				var h Held
				var rel int
				if err := rs.Scan(&h.Name, &h.PortalKey, &rel, &h.FreeAt); err != nil {
					return err
				}
				h.Released = rel != 0
				out = append(out, h)
				return nil
			})
	})
	return out, err
}

// LastHolding returns the newest holding of a name, or ErrNotFound if it
// has none.
func (r *Registry) LastHolding(name string) (Holding, error) {
	var out Holding
	err := r.do(false, func(t *tx) (err error) {
		out, err = t.lastHolding(name)
		return err
	})
	return out, err
}

func (t *tx) lastHolding(name string) (Holding, error) {
	var h Holding
	var to sql.NullInt64
	err := t.row(`SELECT name, blue, portal_key, certificate_key, authority, account, from_time, to_time FROM history WHERE name = ? ORDER BY id DESC LIMIT 1`, name).
		Scan(&h.Name, &h.Blue, &h.PortalKey, &h.CertificateKey, &h.Authority, &h.Account, &h.From, &to)
	if errors.Is(err, sql.ErrNoRows) {
		return Holding{}, ErrNotFound
	}
	if err != nil {
		return Holding{}, err
	}
	if to.Valid {
		v := to.Int64
		h.To = &v
	}
	return h, nil
}

// releaseSpans are the holdings whose certificates bound a release of name
// (P-A4): every history row of the name, each from its start; FreeFrom ends
// each window at the release. Each has as its issuer the authority and the
// account its row stored when the holding opened, which is what that
// holding's CAA record named: it needs no machine, so a machine that was
// removed or added again since leaves it known. A wildcard or a wildcard
// portal also has the issuers of its machine's two pairs while that machine,
// found by its key, was added no later than the row began, and an unknown
// issuer otherwise, because its other account is then no longer known.
func (t *tx) releaseSpans(name string) ([]Span, error) {
	type row struct {
		key, authority, account string
		from                    int64
	}
	var rows []row
	err := t.scanAll(`SELECT portal_key, authority, account, from_time FROM history WHERE name = ? ORDER BY id`,
		[]any{name}, func(rs *sql.Rows) error {
			var r row
			if err := rs.Scan(&r.key, &r.authority, &r.account, &r.from); err != nil {
				return err
			}
			rows = append(rows, r)
			return nil
		})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		// A hold-back is made only by closing a holding.
		return nil, ErrStorage
	}
	var out []Span
	for _, r := range rows {
		sp := Span{From: r.from, Issuers: []Issuer{{Authority: r.authority, Account: r.account}}}
		if strings.HasPrefix(name, "*.") {
			b, err := scanBlue(t.row(`SELECT `+blueSel+` FROM blue WHERE portal_key = ?`, r.key))
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, err
			}
			if err != nil || b.Added > r.from {
				sp.Issuers = append(sp.Issuers, Issuer{})
			} else {
				sp.Issuers = append(sp.Issuers, Issuer{b.Pair.Authority, b.Pair.Account})
				if b.OwnAuthority() {
					sp.Issuers = append(sp.Issuers, Issuer{b.WildcardAuthority, b.WildcardAccount})
				}
			}
		}
		out = append(out, sp)
	}
	return out, nil
}

// Freed is what Release did: the time from which the name is free, and the
// latest end of a certificate the old holder's authorities could have
// issued for it, FreeFrom of every holding, whether or not the wait was
// kept.
type Freed struct {
	FreeAt, CertsUntil int64
}

// Release ends the hold-back on a name at time at (SPEC §5, "Proposed for
// phase P", P-A2, P-A4, P-A5). The caller has looked up the name's CAA
// records itself and seen that they forbid every authority. The name is
// free from FreeFrom of every holding of it, or, with accept, from at.
//
// Refused: ErrExists for a name that is registered; ErrNotHeldBack for a
// name with no hold-back, or one released and free at at; ErrBeforeHolding
// when at is before the newest holding's start or end, as a clock set back
// would give, since FreeFrom counts every wait from at; ErrReleased, with
// the free time in Freed, for a name released and not free at at, unless
// accept, which makes it free from at.
func (r *Registry) Release(name string, accept bool, at int64) (Freed, error) {
	if err := checkTime(at); err != nil {
		return Freed{}, err
	}
	var out Freed
	err := r.do(true, func(t *tx) error {
		if ok, err := t.has(`SELECT 1 FROM name WHERE name = ?`, name); err != nil || ok {
			if err != nil {
				return err
			}
			return exists("this name is registered; close it first")
		}
		var rel int
		var freeAt int64
		err := t.row(`SELECT released, released_at FROM held_back WHERE name = ?`, name).Scan(&rel, &freeAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotHeldBack
		}
		if err != nil {
			return err
		}
		if rel != 0 && at >= freeAt {
			return ErrNotHeldBack
		}
		last, err := t.lastHolding(name)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				// A hold-back is made only by closing a holding.
				return ErrStorage
			}
			return err
		}
		if at < last.From || last.To != nil && at < *last.To {
			return ErrBeforeHolding
		}
		spans, err := t.releaseSpans(name)
		if err != nil {
			return err
		}
		out.CertsUntil = FreeFrom(spans, at)
		if rel != 0 && !accept {
			out.FreeAt = freeAt
			return ErrReleased
		}
		out.FreeAt = out.CertsUntil
		if accept {
			out.FreeAt = at
		}
		_, err = t.exec(`UPDATE held_back SET released = 1, released_at = ? WHERE name = ?`, out.FreeAt, name)
		return err
	})
	if errors.Is(err, ErrReleased) {
		return out, err
	}
	if err != nil {
		return Freed{}, err
	}
	return out, nil
}
