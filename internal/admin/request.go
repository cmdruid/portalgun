package admin

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of the request commands (SPEC §6, "A name's account").
const (
	msgNoPortal    = "refused: that blue portal is not registered"
	msgNoReport    = "refused: the portal has no valid report"
	msgNoRequest   = "refused: the portal's newest report holds no such request"
	msgBadID       = "a request's identifier is 32 lower-case hex digits"
	msgNameExists  = "the name exists"
	msgReqNotValid = "refused: the request is not valid: "
	msgNotReadNow  = "refused: the public host could not be read back just now; a request is approved only from a report read at that moment"
	msgNotNewest   = "refused: the portal's report read just now is not its newest; a request is approved only from its newest report"
	msgReportOld   = "refused: the portal's report is more than an hour old"
	msgLapsed      = "refused: the request has lapsed; the account must ask again"
	msgListFirst   = "refused: run request list first; a request is approved as it was listed"
	reasonLapsed   = "the request has lapsed"
	reasonReused   = "the identifier was used before for another request"
	// reasonNotWildcards: a name under the portal's wildcard may be asked
	// for only by the wildcard's own account.
	reasonNotWildcards = "the name stands under the portal's wildcard, which belongs to another account"
)

const (
	// requestLapse is how long after it was made a request lapses on the
	// portal (SPEC §6, "A name's account"), in seconds.
	requestLapse = 7 * 86400
	// approveMaxAge is how far, in seconds, the report a request is approved
	// from may be behind the admin's clock.
	approveMaxAge = 3600
)

// requestFacts is what the admin knows of a request beyond the request
// itself: the zone of the portal's red portal, whether the name exists
// already, whether it is held back from the asking portal, whether the
// registry saw the request's identifier for that portal with other content,
// how many names the portal holds, and the admin's clock (Unix seconds).
type requestFacts struct {
	Zone     string
	Exists   bool
	HeldBack bool
	Reused   bool
	Now      int64
	// Held is how many static and fixed names the asking portal holds.
	Held int
	// Under is the account of the asking portal's wildcard if the request's
	// name stands under it, else nil.
	Under *grant.Account
	// UnderOwnAuthority is whether that wildcard has an authority of its
	// own, which holds door names only: a request is never one.
	UnderOwnAuthority bool
}

// lapsed reports whether a request made at made has lapsed at now: it was
// made seven days or more before.
func lapsed(made, now int64) bool { return made <= now-requestLapse }

// judgeRequest is the admin's judgement of a request: "" if it could be
// approved as it stands, else the fixed reason it could not. A request whose
// identifier was used before for other content cannot, nor one that has
// lapsed; then it applies the rules `name add` applies to what an operator
// types, by the registry's own check of a name's values and place, then
// whether the name exists already, and then whether it is held back from the
// asking portal, in the registry's own words. It is pure: it looks at no
// file, and the reason never holds any part of the request.
func judgeRequest(q grant.Request, f requestFacts) string {
	if f.Reused {
		return reasonReused
	}
	if lapsed(q.Made, f.Now) {
		return reasonLapsed
	}
	acct := q.Account
	if f.Under != nil {
		// A name under the portal's wildcard: only the wildcard's account
		// may ask for it, and it is then added as `name add` adds a fixed
		// name, with the wildcard's account and no account of its own.
		if acct != *f.Under {
			return reasonNotWildcards
		}
		if f.UnderOwnAuthority {
			return strings.TrimPrefix(registry.CheckOwnAuthorityFixed(false).Error(), registry.ErrInvalid.Error()+": ")
		}
		if err := registry.CheckFixed(q.Name, q.Mode, q.Port); err != nil {
			return strings.TrimPrefix(err.Error(), registry.ErrInvalid.Error()+": ")
		}
		if f.Exists {
			return msgNameExists
		}
		return fullReason(f.Held)
	}
	if err := registry.CheckName(q.Name, f.Zone, q.Mode, q.Port, &acct); err != nil {
		return strings.TrimPrefix(err.Error(), registry.ErrInvalid.Error()+": ")
	}
	if f.Exists {
		return msgNameExists
	}
	if f.HeldBack {
		return strings.TrimPrefix(registry.ErrHeldBack.Error(), "registry: ")
	}
	return fullReason(f.Held)
}

// fullReason is the reason a portal that holds held static and fixed names
// may not have another (registry.CheckNamesHeld), or "".
func fullReason(held int) string {
	if err := registry.CheckNamesHeld(held); err != nil {
		return strings.TrimPrefix(err.Error(), registry.ErrInvalid.Error()+": ")
	}
	return ""
}

// requestFactsOf gathers from the registry what judgeRequest needs to know of
// request q of blue portal blue, beyond zone, reused and now.
func (r *runner) requestFactsOf(q grant.Request, blue, zone string, reused bool, now int64) (requestFacts, error) {
	exists, err := r.nameExists(q.Name)
	if err != nil {
		return requestFacts{}, err
	}
	held, err := r.reg.HeldBackFor(q.Name, blue)
	if err != nil {
		return requestFacts{}, err
	}
	f := requestFacts{Zone: zone, Exists: exists, HeldBack: held, Reused: reused, Now: now}
	ns, err := r.reg.ListNames(blue)
	if err != nil {
		return requestFacts{}, err
	}
	for _, n := range ns {
		if n.Kind == registry.KindStatic || n.Kind == registry.KindFixed {
			f.Held++
		}
	}
	switch w, err := r.reg.WildcardFor(q.Name); {
	case err == nil && w.Blue == blue && w.Account != nil:
		a := *w.Account
		f.Under = &a
		bl, err := r.reg.GetBlue(blue)
		if err != nil {
			return requestFacts{}, err
		}
		f.UnderOwnAuthority = bl.OwnAuthority()
	case err != nil && !errors.Is(err, registry.ErrNotFound):
		return requestFacts{}, err
	}
	return f, nil
}

// approveRefusal says whether a request may be approved from what reading
// the public host back gave just now (state, and p for the portal), at the
// admin's clock now: "" if it may, else the fixed refusal. Only a report that
// red relayed in this very reading, that was accepted as the portal's newest,
// and that is no more than an hour behind the clock will do. It is pure.
func approveRefusal(state readState, p portalRead, now int64) string {
	switch {
	case state != readOK:
		return msgNotReadNow
	case p.relayOld || p.relayAhead:
		return msgNotNewest
	case p.entry == nil || len(p.entry.Report) == 0 || p.relayBad:
		return msgNotReadNow
	case !p.relayCurrent || p.report == nil:
		return msgNotNewest
	case now-p.report.Time > approveMaxAge:
		return msgReportOld
	}
	return ""
}

// requestLine is one line of `request list`: every field that came from a
// report goes through the display rule.
func requestLine(blue string, q grant.Request, reason string) string {
	line := strings.Join([]string{
		blue, q.ID, shown(q.Name), strconv.Itoa(q.Port), shown(string(q.Mode)),
		shown(q.Account.Name) + ":" + strconv.FormatUint(uint64(q.Account.UID), 10),
		"made " + rfc3339(q.Made),
	}, "\t")
	if reason != "" {
		line += "\tnot valid: " + reason
	}
	return line
}

// approvingLine is the line `request approve` prints before it changes
// anything: what it approves. Every field that came from a report goes
// through the display rule.
func approvingLine(q grant.Request) string {
	return "approving " + shown(q.Name) + ", port " + strconv.Itoa(q.Port) + ", mode " + shown(string(q.Mode)) +
		", account " + shown(q.Account.Name) + ":" + strconv.FormatUint(uint64(q.Account.UID), 10) +
		", asked " + rfc3339(q.Made)
}

func parseRequest(rest []string) parsed {
	if len(rest) == 0 {
		return usageErr("")
	}
	sub, rest := rest[0], rest[1:]
	pos, ok := parseMixed(newFlagSet("request "+sub), rest)
	if !ok {
		return usageErr("")
	}
	switch sub {
	case "list":
		if len(pos) > 1 {
			return usageErr("")
		}
		return parsed{act: func(r *runner) int { return r.cmdRequestList(pos) }}
	case "approve", "dismiss":
		if len(pos) != 2 {
			return usageErr("")
		}
		if !registry.ValidRequestID(pos[1]) {
			return usageErr(msgBadID)
		}
		blue, id := pos[0], pos[1]
		if sub == "approve" {
			return parsed{act: func(r *runner) int { return r.cmdRequestApprove(blue, id) }}
		}
		return parsed{act: func(r *runner) int { return r.cmdRequestDismiss(blue, id) }}
	}
	return usageErr("")
}

// cmdRequestList shows, for each portal, the pending requests of its newest
// valid report that the admin has not dismissed. The reports are read back as
// `status` reads them. What `status` says on its standard output about a red
// portal that cannot be read back (exit status 1), about a portal with no
// report, and about something red relayed that is not the portal's report, is
// said here on the standard error, so that standard output holds only
// requests; the exit status is `status`'s.
func (r *runner) cmdRequestList(pos []string) int {
	var reds []registry.Red
	if len(pos) == 1 {
		red, err := r.reg.GetRed(pos[0])
		if err != nil {
			return r.regErr(err)
		}
		reds = []registry.Red{red}
	} else {
		var err error
		if reds, err = r.reg.ListReds(); err != nil {
			return r.regErr(err)
		}
	}
	reads, err := r.readAll(reds)
	if err != nil {
		return r.regErr(err)
	}
	code := exitOK
	for _, rr := range reads {
		if r.warnRead(rr) {
			code = exitFail
		}
		for _, p := range rr.portals {
			if p.relayBad {
				r.warn("portal " + p.blue.Name + ": red relayed something that is not this portal's report")
			}
			if p.report == nil {
				r.warn("portal " + p.blue.Name + ": no report")
				continue
			}
			dismissed, err := r.reg.DismissedRequests(p.blue.Name)
			if err != nil {
				return r.regErr(err)
			}
			for _, q := range p.report.Requests {
				m, err := r.reg.RecallRequest(p.blue.Name, q)
				if err != nil {
					return r.regErr(err)
				}
				reused := m == registry.RequestOther
				if !reused && slices.Contains(dismissed, q.ID) {
					continue
				}
				f, err := r.requestFactsOf(q, p.blue.Name, rr.red.Zone, reused, r.now())
				if err != nil {
					return r.regErr(err)
				}
				if !reused {
					if _, err := r.reg.RememberRequest(p.blue.Name, q, true, r.now()); err != nil {
						return r.regErr(err)
					}
				}
				r.say("%s", requestLine(p.blue.Name, q, judgeRequest(q, f)))
			}
		}
	}
	return code
}

func (r *runner) warn(text string) { r.env.Stderr.Write([]byte(text + "\n")) }

// warnRead says on standard error, as `request list` does, that the public
// host could not be read back, and reports whether it said so.
func (r *runner) warnRead(rr redRead) bool {
	switch rr.state {
	case readFailed:
		r.warn("red " + rr.red.Name + ": could not be read back")
		return true
	case readUnusable:
		r.warn("red " + rr.red.Name + ": gave no usable status")
		return true
	}
	return false
}

// nameExists reports whether the registry holds the name, pending or active.
func (r *runner) nameExists(name string) (bool, error) {
	_, err := r.reg.GetName(name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, registry.ErrNotFound):
		return false, nil
	}
	return false, err
}

// requestOf reads the public host back, as `status` does, and finds the
// request with identifier id in the newest valid report of blue portal blue.
// With fresh (for `request approve`) that report must be the one red relayed
// in this very reading, accepted as the newest and no more than an hour old
// (approveRefusal); without, the stored report will do, and a public host
// that could not be read back is said on standard error, as `request list`
// says it, with exit status 1. It returns the request, the red portal and
// that exit status, or the exit status of the refusal it printed and ok
// false.
func (r *runner) requestOf(blue, id string, fresh bool) (q grant.Request, red registry.Red, code int, ok bool) {
	b, err := r.reg.GetBlue(blue)
	if errors.Is(err, registry.ErrNotFound) {
		return q, red, r.fail(msgNoPortal), false
	} else if err != nil {
		return q, red, r.regErr(err), false
	}
	if red, err = r.reg.GetRed(b.Red); err != nil {
		return q, red, r.regErr(err), false
	}
	rr, err := r.readBack(red)
	if err != nil {
		return q, red, r.regErr(err), false
	}
	code = exitOK
	if !fresh && r.warnRead(rr) {
		code = exitFail
	}
	for _, p := range rr.portals {
		if p.blue.Name != b.Name {
			continue
		}
		if p.report == nil {
			return q, red, r.fail(msgNoReport), false
		}
		if fresh {
			if why := approveRefusal(rr.state, p, r.now()); why != "" {
				return q, red, r.fail(why), false
			}
		}
		for _, q := range p.report.Requests {
			if q.ID == id {
				return q, red, code, true
			}
		}
	}
	return q, red, r.fail(msgNoRequest), false
}

// cmdRequestApprove does what `name add` does with the request's values.
func (r *runner) cmdRequestApprove(blue, id string) int {
	q, red, code, ok := r.requestOf(blue, id, true)
	if !ok {
		return code
	}
	m, err := r.reg.RecallRequest(blue, q)
	if err != nil {
		return r.regErr(err)
	}
	if m == registry.RequestOther {
		return r.fail(msgReqNotValid + reasonReused)
	}
	now := r.now()
	if lapsed(q.Made, now) {
		return r.fail(msgLapsed)
	}
	if m != registry.RequestListed {
		return r.fail(msgListFirst)
	}
	f, err := r.requestFactsOf(q, blue, red.Zone, false, now)
	if err != nil {
		return r.regErr(err)
	}
	if reason := judgeRequest(q, f); reason != "" {
		return r.fail(msgReqNotValid + reason)
	}
	r.say("%s", approvingLine(q))
	if f.Under != nil {
		return r.addFixed(q.Name, registry.NameOptions{Mode: q.Mode, Port: q.Port}, " by approval of request "+q.ID)
	}
	acct := q.Account
	return r.addName(q.Name, blue, registry.NameOptions{Mode: q.Mode, Port: q.Port, Account: &acct}, " by approval of request "+q.ID)
}

// cmdRequestDismiss stops a request being shown. Dismissing twice is not an
// error. It works from the stored report when the public host cannot be read
// back, and then says so and exits 1.
func (r *runner) cmdRequestDismiss(blue, id string) int {
	q, _, code, ok := r.requestOf(blue, id, false)
	if !ok {
		return code
	}
	if m, err := r.reg.RememberRequest(blue, q, false, r.now()); err != nil {
		return r.regErr(err)
	} else if m == registry.RequestOther {
		return r.fail(msgReqNotValid + reasonReused)
	}
	if err := r.reg.DismissRequest(blue, id, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("request dismiss " + blue + " " + id)
	r.say("request %s dismissed", id)
	return code
}
