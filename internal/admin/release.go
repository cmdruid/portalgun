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
	msgCAAAllows     = "refused: the CAA records that govern the name, at it or the nearest above it in its zone, do not forbid every authority to issue for it; make them do so, then release"
	msgNoZone        = "refused: no gateway's zone holds this name"
	msgClockBehind   = "refused: this host's clock is before the name's last holding; nothing was changed"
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

// caaSet is the CAA record set at one name as the admin's lookup saw it;
// a name with no CAA record, or no such name, has an empty set.
type caaSet struct {
	Name    string
	Records []CAARecord
}

// caaForbidsAll reports whether the CAA record sets on the climb from a
// held-back name's owner up to its zone's apex, owner first, forbid every
// authority to issue for it (P-A3, as the stage (i) security review
// corrected it). The relevant set is the first that is not empty, as
// RFC 8659 §3 has an authority find it; it must hold at least one record
// whose tag is issue, and every record whose tag is issue or issuewild must
// have an empty issuer (";"). Tags are read in any letter case. A record
// whose value cannot be read counts as naming an issuer. When every set up
// to and including the apex is empty, nothing in the zone forbids issuance,
// and it is false.
//
// A record of any other tag, iodef or one this program does not know, is
// not read, marked critical or not. An authority must refuse to issue on a
// critical tag it does not know, which only restricts; but whether a tag is
// unknown is each authority's own judgement, and one that knows the tag is
// not stopped by it. So the rule does not count on it, and requires the
// issue ";" shape all the same. It is pure.
func caaForbidsAll(sets []caaSet) bool {
	for _, s := range sets {
		if len(s.Records) == 0 {
			continue
		}
		issue := false
		for _, rec := range s.Records {
			isIssue := strings.EqualFold(rec.Tag, "issue")
			if !isIssue && !strings.EqualFold(rec.Tag, "issuewild") {
				continue
			}
			v, err := ParseCAAValue(rec.Value)
			if err != nil || v.Issuer != "" {
				return false
			}
			issue = issue || isIssue
		}
		return issue
	}
	return false
}

// caaClimb is the names whose CAA record sets an authority reads for owner,
// in order, as far as zone: owner, each name above it, and zone's apex
// last. It is false when owner is neither zone nor under it. It is pure.
func caaClimb(owner, zone names.Name) ([]names.Name, bool) {
	if owner == zone && !zone.IsZero() {
		return []names.Name{zone}, true
	}
	labels, ok := owner.Below(zone)
	if !ok {
		return nil, false
	}
	out := make([]names.Name, 0, len(labels)+1)
	for i := range labels {
		n, err := names.Parse(strings.Join(labels[i:], ".") + "." + zone.String())
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return append(out, zone), true
}

// zoneOf is the zone of the gateway whose zone holds n, or the zero name
// when none does; no two gateways' zones nest, so there is at most one.
func (r *runner) zoneOf(n names.Name) (names.Name, error) {
	reds, err := r.reg.ListReds()
	if err != nil {
		return names.Name{}, err
	}
	for _, red := range reds {
		z, err := names.Parse(red.Zone)
		if err != nil {
			continue
		}
		if _, below := n.Below(z); below || n == z {
			return z, nil
		}
	}
	return names.Name{}, nil
}

// caaSets looks up the CAA record sets of climb in order, through the
// resolver of verify, up to and including the first that is not empty. A
// name that does not exist has an empty set; any other failure is
// returned.
func (r *runner) caaSets(climb []names.Name) ([]caaSet, error) {
	var out []caaSet
	for _, n := range climb {
		recs, err := r.env.Resolver.CAA(r.ctx, n)
		switch {
		case errors.Is(err, ErrNoSuchName):
			recs = nil
		case err != nil:
			return nil, err
		}
		out = append(out, caaSet{Name: n.String(), Records: recs})
		if len(recs) > 0 {
			return out, nil
		}
	}
	return out, nil
}

// caaOwner is the name whose CAA records govern certificates for a held-back
// name: the name itself, or for a wildcard "*.<label>.<zone>" the name
// "<label>.<zone>".
func caaOwner(name string) (names.Name, bool) {
	n, err := names.Parse(strings.TrimPrefix(name, "*."))
	return n, err == nil
}

// cmdRelease is `release`: it ends the hold-back on a name once the admin's
// own lookup sees that the relevant CAA record set forbids every authority
// (caaForbidsAll), free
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
	zone, err := r.zoneOf(owner)
	if err != nil {
		return r.regErr(err)
	}
	climb, ok := caaClimb(owner, zone)
	if !ok {
		return r.fail(msgNoZone)
	}
	sets, err := r.caaSets(climb)
	if err != nil {
		r.unvouchedSaid = true
		return r.fail(msgCAAUnreadable)
	}
	if !caaForbidsAll(sets) {
		return r.fail(msgCAAAllows)
	}
	f, err := r.reg.Release(name, accept, now)
	switch {
	case errors.Is(err, registry.ErrExists):
		return r.fail(msgRegistered)
	case errors.Is(err, registry.ErrNotHeldBack):
		return r.fail(msgNotHeldBack)
	case errors.Is(err, registry.ErrBeforeHolding):
		return r.fail(msgClockBehind)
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
