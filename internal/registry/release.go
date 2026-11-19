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
)

// CAAReuse is how old a CAA lookup an authority may rely on (SPEC §5,
// "Proposed for phase P", P-A4): eight hours, in seconds.
const CAAReuse = 8 * 3600

const day = 86400

// letsEncryptMaxLifetime is the longest certificate Let's Encrypt
// production issues on any profile it offers, in seconds: 90 days.
const letsEncryptMaxLifetime = 90 * day

// authorityKind is how FreeFrom treats an account's authority.
type authorityKind int

const (
	// authorityOther is bound only by the Baseline Requirements.
	authorityOther authorityKind = iota
	// authorityStaging issues certificates no browser trusts.
	authorityStaging
	// authorityLetsEncrypt is Let's Encrypt production.
	authorityLetsEncrypt
)

// authorityHosts is the build's table of the authority hosts FreeFrom knows,
// one row per host. A host not in it is authorityOther.
var authorityHosts = []struct {
	host string
	kind authorityKind
}{
	{"acme-staging-v02.api.letsencrypt.org", authorityStaging},
	{"acme-v02.api.letsencrypt.org", authorityLetsEncrypt},
}

// authorityOf classifies an account address by its host: an https address
// with no user, no port and a host exactly as authorityHosts spells it is
// of that host's kind; anything else, an empty or unreadable
// address among them, is authorityOther.
func authorityOf(account string) authorityKind {
	u, err := url.Parse(account)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return authorityOther
	}
	for _, h := range authorityHosts {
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

// FreeFrom is the time from which a released name is free (SPEC §5,
// "Proposed for phase P", P-A4): the latest, over the accounts, of the end
// of the longest certificate the account's authority could have issued for
// it from from, its holding's start, until at + CAAReuse, the last moment an
// authority may rely on the lookup the admin made at at. A staging account
// gives at; a Let's Encrypt production one at + CAAReuse + 90 days; any
// other, an empty one included, the Baseline Requirements' bound by
// issuance date. No accounts counts as one unknown account. It is pure.
func FreeFrom(accounts []string, from, at int64) int64 {
	if len(accounts) == 0 {
		accounts = []string{""}
	}
	last := at + CAAReuse
	free := at
	for _, a := range accounts {
		switch authorityOf(a) {
		case authorityStaging:
			free = max(free, at)
		case authorityLetsEncrypt:
			free = max(free, last+letsEncryptMaxLifetime)
		default:
			free = max(free, brLatestEnd(from, last))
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
	err := t.row(`SELECT name, blue, portal_key, certificate_key, account, from_time, to_time FROM history WHERE name = ? ORDER BY id DESC LIMIT 1`, name).
		Scan(&h.Name, &h.Blue, &h.PortalKey, &h.CertificateKey, &h.Account, &h.From, &to)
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

// releaseAccounts are the accounts whose certificates bound a release of
// name (P-A4): the account of its newest holding and, for a wildcard, the
// accounts of the machine of that holding, found by its machine key, while
// it exists; for a wildcard whose machine is gone, an unknown account,
// because its second account is no longer known.
func (t *tx) releaseAccounts(name string, h Holding) ([]string, error) {
	accounts := []string{h.Account}
	if !strings.HasPrefix(name, "*.") {
		return accounts, nil
	}
	b, err := scanBlue(t.row(`SELECT `+blueSel+` FROM blue WHERE portal_key = ?`, h.PortalKey))
	if errors.Is(err, sql.ErrNoRows) {
		return append(accounts, ""), nil
	}
	if err != nil {
		return nil, err
	}
	accounts = append(accounts, b.Pair.Account)
	if b.WildcardAccount != "" {
		accounts = append(accounts, b.WildcardAccount)
	}
	return accounts, nil
}

// Freed is what Release did: the time from which the name is free, and the
// latest end of a certificate the old holder's authorities could have
// issued for it, FreeFrom by its accounts, whether or not the wait was kept.
type Freed struct {
	FreeAt, CertsUntil int64
}

// Release ends the hold-back on a name at time at (SPEC §5, "Proposed for
// phase P", P-A2, P-A4, P-A5). The caller has looked up the name's CAA
// records itself and seen that none lets an authority issue. The name is
// free from FreeFrom of the accounts of its last holding, or, with accept,
// from at.
//
// Refused: ErrExists for a name that is registered; ErrNotHeldBack for a
// name with no hold-back, or one released and free at at; ErrReleased, with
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
		h, err := t.lastHolding(name)
		if errors.Is(err, ErrNotFound) {
			// A hold-back is made only by closing a holding.
			return ErrStorage
		}
		if err != nil {
			return err
		}
		accounts, err := t.releaseAccounts(name, h)
		if err != nil {
			return err
		}
		out.CertsUntil = FreeFrom(accounts, h.From, at)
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
