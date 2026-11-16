package admin

import (
	"bufio"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of the request commands (SPEC §6, "A name's account").
const (
	msgNoPortal    = "refused: that machine is not registered"
	msgNoReport    = "refused: the machine has no valid report"
	msgNoRequest   = "refused: the machine's newest report holds no such request"
	msgBadRef      = "a request is given as <machine>/<id>"
	msgShortID     = "a request's identifier is given by at least its first 8 hex digits"
	msgBadID       = "a request's identifier is lower-case hex digits, at most 32"
	msgManyRequest = "refused: the identifier given starts more than one request of the machine; give more of it"
	msgNotApproved = "not approved"
	msgQuestion    = "Sign and publish? [y/N] "
	msgNameExists  = "the name exists"
	msgReqNotValid = "refused: the request is not valid: "
	msgNotReadNow  = "refused: the public host could not be read back just now; a request is approved only from a report read at that moment"
	msgNotNewest   = "refused: the machine's report read just now is not its newest; a request is approved only from its newest report"
	msgReportOld   = "refused: the machine's report is more than an hour old"
	msgLapsed      = "refused: the request has lapsed; the account must ask again"
	msgListFirst   = "refused: run `portalgun requests` first; a request is approved as it was listed"
	reasonLapsed   = "the request has lapsed"
	reasonReused   = "the identifier was used before for another request"
	// reasonNotWildcards: a name under the machine's wildcard may be asked
	// for only by the wildcard's own account.
	reasonNotWildcards = "the name stands under the machine's wildcard, which belongs to another account"
)

const (
	// requestLapse is how long after it was made a request lapses on the
	// machine (SPEC §6, "A name's account"), in seconds.
	requestLapse = 7 * 86400
	// approveMaxAge is how far, in seconds, the report a request is approved
	// from may be behind the admin's clock.
	approveMaxAge = 3600
)

// requestFacts is what the admin knows of a request beyond the request
// itself: the zone of the machine's red, whether the name exists
// already, whether it is held back from the asking machine, whether the
// registry saw the request's identifier for that machine with other content,
// how many names the machine holds, and the admin's clock (Unix seconds).
type requestFacts struct {
	Zone     string
	Exists   bool
	HeldBack bool
	Reused   bool
	Now      int64
	// Held is how many static and fixed names the asking machine holds.
	Held int
	// Under is the account of the asking machine's wildcard if the request's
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
// lapsed; then it applies the rules `open` applies to what an operator
// types, by the registry's own check of a name's values and place, then
// whether the name exists already, and then whether it is held back from the
// asking machine, in the registry's own words. It is pure: it looks at no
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
		// A name under the machine's wildcard: only the wildcard's account
		// may ask for it, and it is then added as `open` adds a fixed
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

// fullReason is the reason a machine that holds held static and fixed names
// may not have another (registry.CheckNamesHeld), or "".
func fullReason(held int) string {
	if err := registry.CheckNamesHeld(held); err != nil {
		return strings.TrimPrefix(err.Error(), registry.ErrInvalid.Error()+": ")
	}
	return ""
}

// requestFactsOf gathers from the registry what judgeRequest needs to know of
// request q of blue blue, beyond zone, reused and now.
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
// the public host back gave just now (state, and p for the machine), at the
// admin's clock now: "" if it may, else the fixed refusal. Only a report that
// red relayed in this very reading, that was accepted as the machine's newest,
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

// idPrefix is the first 8 hex digits of a request's identifier, which
// `requests` prints after the machine's name.
func idPrefix(id string) string {
	if len(id) < 8 {
		return id
	}
	return id[:8]
}

// requestLine is one line of `requests`: every field that came from a
// report goes through the display rule.
func requestLine(blue string, q grant.Request, reason string) string {
	line := strings.Join([]string{
		blue + "/" + idPrefix(q.ID), shown(q.Name), strconv.Itoa(q.Port), shown(accessWord(q.Mode)),
		shown(q.Account.Name) + ":" + strconv.FormatUint(uint64(q.Account.UID), 10),
		"made " + rfc3339(q.Made),
	}, "\t")
	if reason != "" {
		line += "\tnot valid: " + reason
	}
	return line
}

// approvalLines are the lines `approve` prints before it asks: what it would
// sign, each on its own line. Every field that came from a report goes
// through the display rule.
func approvalLines(blue string, q grant.Request) []string {
	return []string{
		"machine: " + blue,
		"request: " + shown(q.ID) + ", made " + rfc3339(q.Made),
		"account: " + shown(q.Account.Name) + " (" + strconv.FormatUint(uint64(q.Account.UID), 10) + ")",
		"leads to: port " + strconv.Itoa(q.Port),
		"portal: " + shown(q.Name),
		"access: " + shown(accessWord(q.Mode)),
	}
}

// splitRequestRef reads `<machine>/<id>`: the machine, and the identifier or
// its prefix of at least 8 lower-case hex digits. It returns the fixed text of
// what is wrong, or "".
func splitRequestRef(ref string) (blue, id, why string) {
	blue, id, found := strings.Cut(ref, "/")
	switch {
	case !found || blue == "" || id == "":
		return "", "", msgBadRef
	case !lowerHex(id) || len(id) > 32:
		return "", "", msgBadID
	case len(id) < 8:
		return "", "", msgShortID
	}
	return blue, id, ""
}

func lowerHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return s != ""
}

// matchRequest finds the request whose identifier id starts, among ids: the
// index, or the fixed refusal for none and for more than one.
func matchRequest(id string, ids []string) (int, string) {
	at := -1
	for i, c := range ids {
		if strings.HasPrefix(c, id) {
			if at >= 0 {
				return -1, msgManyRequest
			}
			at = i
		}
	}
	if at < 0 {
		return -1, msgNoRequest
	}
	return at, ""
}

// isYes reads the answer to the question of `approve`: y or yes, in any
// case, with the space around it ignored.
func isYes(line string) bool {
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

func parseRequests(rest []string) parsed {
	pos, ok := parseMixed(newFlagSet("requests"), rest)
	if !ok || len(pos) > 1 {
		return usageErr("")
	}
	return parsed{act: func(r *runner) int { return r.cmdRequests(pos) }}
}

func parseApprove(rest []string) parsed {
	fs := newFlagSet("approve")
	yes := fs.Bool("yes", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	blue, id, why := splitRequestRef(pos[0])
	if why != "" {
		return usageErr(why)
	}
	skip := *yes
	return parsed{act: func(r *runner) int { return r.cmdApprove(blue, id, skip) }}
}

func parseDismiss(rest []string) parsed {
	pos, ok := parseMixed(newFlagSet("dismiss"), rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	blue, id, why := splitRequestRef(pos[0])
	if why != "" {
		return usageErr(why)
	}
	return parsed{act: func(r *runner) int { return r.cmdDismiss(blue, id) }}
}

// cmdRequests shows, for each machine, the pending requests of its newest
// valid report that the admin has not dismissed. The reports are read back as
// `status` reads them. What `status` says on its standard output about a red
// machine that cannot be read back (exit status 1), about a machine with no
// report, and about something red relayed that is not the machine's report, is
// said here on the standard error, so that standard output holds only
// requests; the exit status is `status`'s.
func (r *runner) cmdRequests(pos []string) int {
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
				r.warn("machine " + p.blue.Name + ": the gateway relayed something that is not this machine's report")
			}
			if p.report == nil {
				r.warn("machine " + p.blue.Name + ": no report")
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

// warnRead says on standard error, as `requests` does, that the public
// host could not be read back, and reports whether it said so.
func (r *runner) warnRead(rr redRead) bool {
	switch rr.state {
	case readFailed:
		r.warn("gateway " + rr.red.Name + ": could not be read back")
		return true
	case readUnusable:
		r.warn("gateway " + rr.red.Name + ": gave no usable status")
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
// request with identifier id in the newest valid report of blue blue.
// With fresh (for `approve`) that report must be the one red relayed
// in this very reading, accepted as the newest and no more than an hour old
// (approveRefusal); without, the stored report will do, and a public host
// that could not be read back is said on standard error, as `requests`
// says it, with exit status 1. It returns the request, the red and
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
		var ids []string
		for _, q := range p.report.Requests {
			ids = append(ids, q.ID)
		}
		i, why := matchRequest(id, ids)
		if why != "" {
			return q, red, r.fail(why), false
		}
		return p.report.Requests[i], red, code, true
	}
	return q, red, r.fail(msgNoRequest), false
}

// cmdApprove does what `open` does with the request's values. After every
// check that can refuse the request has passed it says what it would sign and,
// unless skip (--yes), asks; only y or yes goes on.
func (r *runner) cmdApprove(blue, id string, skip bool) int {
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
	for _, line := range approvalLines(blue, q) {
		r.say("%s", line)
	}
	if !skip {
		io.WriteString(r.env.Stdout, msgQuestion)
		if !isYes(r.readAnswer()) {
			io.WriteString(r.env.Stdout, "\n")
			r.warn(msgNotApproved)
			return exitFail
		}
	}
	if f.Under != nil {
		return r.addFixed(q.Name, registry.NameOptions{Mode: q.Mode, Port: q.Port}, " by approval of request "+q.ID)
	}
	acct := q.Account
	return r.addName(q.Name, blue, registry.NameOptions{Mode: q.Mode, Port: q.Port, Account: &acct}, " by approval of request "+q.ID)
}

// readAnswer reads one line of standard input, through a size limit; "" at
// the end of input or when there is no input.
func (r *runner) readAnswer() string {
	if r.env.Stdin == nil {
		return ""
	}
	line, _ := bufio.NewReader(io.LimitReader(r.env.Stdin, 256)).ReadString('\n')
	return line
}

// cmdDismiss stops a request being shown. Dismissing twice is not an
// error. It works from the stored report when the public host cannot be read
// back, and then says so and exits 1.
func (r *runner) cmdDismiss(blue, id string) int {
	q, _, code, ok := r.requestOf(blue, id, false)
	if !ok {
		return code
	}
	if m, err := r.reg.RememberRequest(blue, q, false, r.now()); err != nil {
		return r.regErr(err)
	} else if m == registry.RequestOther {
		return r.fail(msgReqNotValid + reasonReused)
	}
	if err := r.reg.DismissRequest(blue, q.ID, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("request dismiss " + blue + " " + q.ID)
	r.say("request %s dismissed", q.ID)
	return code
}
