package admin

import (
	"errors"
	"strings"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of release (SPEC §5 and §9, "Proposed for phase P", P-A).
const (
	msgNotHeldBack   = "refused: this name is not held back"
	msgRegistered    = "refused: this name is registered; close it first"
	msgReleasedAt    = "refused: this name is released already; it is free from "
	msgCAAAllows     = "refused: a CAA record at the name still lets an authority issue for it; remove it, then release"
	msgCAAUnreadable = "refused: the name's CAA records could not be looked up, or the resolver did not vouch for them; nothing was changed"
	// msgOldCertificates is what release --accept-old-certificates says on
	// standard error, before the time and after it.
	msgOldCertificates  = "the old machine may still hold a certificate for this name, valid until at most "
	msgOldCertificates2 = "; whoever holds that machine's keys, with the gateway or the network path, can serve this name in place of its new machine until then"
)

// parseRelease reads `release <name> [--accept-old-certificates]`: exactly
// one name (P-A1).
func parseRelease(rest []string) parsed {
	fs := newFlagSet("release")
	accept := fs.Bool("accept-old-certificates", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	name := pos[0]
	return parsed{act: func(r *runner) int { return r.cmdRelease(name, *accept) }}
}

// parseList reads `list [--held]`.
func parseList(rest []string) parsed {
	fs := newFlagSet("list")
	held := fs.Bool("held", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 0 {
		return usageErr("")
	}
	if *held {
		return parsed{act: listHeld}
	}
	return parsed{act: cmdList}
}

// caaAllowsNobody reports whether no record of recs lets an authority issue
// (P-A3): every record whose tag is issue or issuewild, in any letter case,
// has an empty issuer. A record that names any issuer, the new holder's
// included, allows; so does one whose value cannot be read. No such record
// at all allows nobody. It is pure.
func caaAllowsNobody(recs []CAARecord) bool {
	for _, rec := range recs {
		if !strings.EqualFold(rec.Tag, "issue") && !strings.EqualFold(rec.Tag, "issuewild") {
			continue
		}
		v, err := ParseCAAValue(rec.Value)
		if err != nil || v.Issuer != "" {
			return false
		}
	}
	return true
}

// caaOwner is the name whose CAA records govern certificates for a held-back
// name: the name itself, or for a wildcard "*.<label>.<zone>" the name
// "<label>.<zone>".
func caaOwner(name string) (names.Name, bool) {
	n, err := names.Parse(strings.TrimPrefix(name, "*."))
	return n, err == nil
}

// cmdRelease is `release`: it ends the hold-back on a name once the admin's
// own lookup sees no CAA record at it that lets an authority issue, free
// from the time the old holder's certificates have run out, or at once with
// accept (P-A1 to P-A6). It signs and pushes nothing.
func (r *runner) cmdRelease(name string, accept bool) int {
	now := r.now()
	if _, err := r.reg.GetName(name); err == nil {
		return r.fail(msgRegistered)
	} else if !errors.Is(err, registry.ErrNotFound) {
		return r.regErr(err)
	}
	held, err := r.reg.HeldBack()
	if err != nil {
		return r.regErr(err)
	}
	i := -1
	for j, h := range held {
		if h.Name == name {
			i = j
		}
	}
	if i < 0 || held[i].FreeBy(now) {
		return r.fail(msgNotHeldBack)
	}
	if held[i].Released && !accept {
		return r.fail(msgReleasedAt + rfc3339(held[i].FreeAt))
	}
	owner, ok := caaOwner(name)
	if !ok {
		return r.fail("the registry failed (storage)")
	}
	recs, err := r.env.Resolver.CAA(r.ctx, owner)
	switch {
	case errors.Is(err, ErrNoSuchName):
		recs = nil
	case err != nil:
		r.unvouchedSaid = true
		return r.fail(msgCAAUnreadable)
	}
	if !caaAllowsNobody(recs) {
		return r.fail(msgCAAAllows)
	}
	f, err := r.reg.Release(name, accept, now)
	switch {
	case errors.Is(err, registry.ErrExists):
		return r.fail(msgRegistered)
	case errors.Is(err, registry.ErrNotHeldBack):
		return r.fail(msgNotHeldBack)
	case errors.Is(err, registry.ErrReleased):
		return r.fail(msgReleasedAt + rfc3339(f.FreeAt))
	case err != nil:
		return r.regErr(err)
	}
	if accept {
		r.logAction("release " + name + " --accept-old-certificates")
	} else {
		r.logAction("release " + name)
	}
	if f.FreeAt <= now {
		r.say("name %s is released now", name)
	} else {
		r.say("name %s is released; another machine may have it from %s", name, rfc3339(f.FreeAt))
	}
	if accept {
		r.warn(msgOldCertificates + rfc3339(f.CertsUntil) + msgOldCertificates2)
	}
	return exitOK
}

// listHeld is `list --held` (P-A7): one line for each held-back name, by
// name: the name, the machine of its last holding (or "-" when that machine,
// with those keys, is gone), when that holding was closed, and "held" or the
// time from which it is free.
func listHeld(r *runner) int {
	held, err := r.reg.HeldBack()
	if err != nil {
		return r.regErr(err)
	}
	for _, h := range held {
		last, err := r.reg.LastHolding(h.Name)
		if err != nil {
			return r.regErr(err)
		}
		if last.To == nil {
			return r.fail("the registry failed (storage)")
		}
		machine := "-"
		if b, err := r.reg.GetBlue(last.Blue); err == nil && b.Pair.PortalKey == last.PortalKey {
			machine = last.Blue
		} else if err != nil && !errors.Is(err, registry.ErrNotFound) {
			return r.regErr(err)
		}
		state := "held"
		if h.Released {
			state = "free from " + rfc3339(h.FreeAt)
		}
		r.say("%s %s closed %s %s", h.Name, machine, rfc3339(*last.To), state)
	}
	return exitOK
}
