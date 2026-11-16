package admin

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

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
	// msgDismissedPrefix: a dismissed request is approved only by its full
	// identifier, never by a prefix.
	msgDismissedPrefix = "refused: that request was dismissed; a dismissed request is approved only by its full identifier"
	reasonLapsed       = "the request has lapsed"
	reasonReused       = "the identifier was used before for another request"
	// reasonNotWildcards: a name under the machine's wildcard may be asked
	// for only by the wildcard's own account.
	reasonNotWildcards = "the name stands under the machine's wildcard, which belongs to another account"
	// The reasons of SPEC §6 ("Proposed for phase M"), C-6, R-10 and R-13.
	reasonNoWildcard  = "an unlisted portal stands under the machine's wildcard, and this machine has none"
	reasonApproved    = "the request was approved already"
	reasonSocketNamed = "the socket is not named after the asking account"
	reasonDoorShaped  = "the name has the shape of an unlisted portal's"
	reasonRoute       = "a route is a plain path, one or more of DELETE GET HEAD OPTIONS PATCH POST PUT in that order, and a body of 0 to 16 MiB"
	reasonInBlock     = "a port inside the port block of the machine's random names cannot be used"
	// msgTTLNeedsKey is the usage refusal of `approve --key-max-ttl` for a
	// request whose access has no key.
	msgTTLNeedsKey = "--key-max-ttl goes with a request whose access has key"
	msgBadTTL      = "--key-max-ttl is a duration such as 90m or 12h, or whole days such as 90d"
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
	// Wildcard is whether the asking machine has a wildcard, active or
	// pending, which an unlisted portal stands under; BlockFirst and
	// BlockLast are its random names' port block, 0 and 0 for none.
	Wildcard              bool
	BlockFirst, BlockLast int
	// Approved is whether a request of the machine with this identifier was
	// ever approved, also if its portal was closed since
	// (registry.HasRequest).
	Approved bool
	// Dests are the machine's other static and fixed names that lead to the
	// request's destination.
	Dests []destFact
}

// destFact is a name that leads to the destination a request asks for: its
// kind, its mode and its owner (its own account, or a chosen fixed name's
// wildcard's).
type destFact struct {
	Kind  registry.Kind
	Mode  grant.Mode
	Owner *grant.Account
}

// requestOptions are the options a request asks for, as `open` would give
// them: account is the portal's own account (nil for a chosen name under the
// wildcard), and an unlisted request is a door that records the request.
// Adding the name marks the request approved, for good.
func requestOptions(q grant.Request, account *grant.Account, keyTTL int64) registry.NameOptions {
	o := registry.NameOptions{Mode: q.Mode, Port: q.Port, Socket: q.Socket, Account: account, KeyMaxTTL: keyTTL, Approves: q.ID}
	if q.Route != nil {
		o.Route = &grant.Route{Path: q.Route.Path, Methods: slices.Clone(q.Route.Methods), MaxBody: q.Route.MaxBody}
	}
	if q.Name == "" {
		o.Door, o.RequestID = true, q.ID
	}
	return o
}

// invalidReason is the fixed text of a registry refusal of ErrInvalid.
func invalidReason(err error) string {
	return strings.TrimPrefix(err.Error(), registry.ErrInvalid.Error()+": ")
}

// placeReason applies the rules of where a request leads that need the
// machine's other names, in the registry's words: the socket is named after
// the asking account (R-10), a port is outside the random names' port block,
// and every other name that leads there may share it with a name of kind
// kind owned by owner (registry.CheckSharedDest). It is pure.
func placeReason(q grant.Request, kind registry.Kind, owner *grant.Account, f requestFacts) string {
	if grant.CheckRoute(q.Mode, q.Route) != nil {
		return reasonRoute
	}
	if q.Socket != "" && !grant.SocketNamedAfter(q.Socket, q.Account.Name) {
		return reasonSocketNamed
	}
	if q.Socket == "" && f.BlockFirst > 0 && q.Port >= f.BlockFirst && q.Port <= f.BlockLast {
		return reasonInBlock
	}
	for _, d := range f.Dests {
		if err := registry.CheckSharedDest(kind, q.Mode, owner, d.Kind, d.Mode, d.Owner); err != nil {
			return invalidReason(err)
		}
	}
	return ""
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
// asking machine, in the registry's own words; then where it leads
// (placeReason) and the most names a machine holds. An unlisted request
// (no name) is judged as `open` judges an unlisted portal of the request's
// account (judgeUnlisted). It is pure: it looks at no file, and the reason
// never holds any part of the request.
func judgeRequest(q grant.Request, f requestFacts) string {
	if f.Reused {
		return reasonReused
	}
	if lapsed(q.Made, f.Now) {
		return reasonLapsed
	}
	acct := q.Account
	if q.Name == "" {
		return judgeUnlisted(q, f)
	}
	if f.Under != nil {
		// A name under the machine's wildcard: only the wildcard's account
		// may ask for it, and it is then added as `open` adds a fixed
		// name, with the wildcard's account and no account of its own.
		if acct != *f.Under {
			return reasonNotWildcards
		}
		// R-13: never a chosen name that looks unlisted, whether or not
		// such a portal exists.
		if grant.DoorShaped(q.Name) {
			return reasonDoorShaped
		}
		if f.UnderOwnAuthority {
			return invalidReason(registry.CheckOwnAuthorityFixed(false))
		}
		if err := registry.CheckFixedWith(q.Name, requestOptions(q, nil, 0)); err != nil {
			return invalidReason(err)
		}
		if f.Exists {
			return msgNameExists
		}
		if f.Approved {
			return reasonApproved
		}
		if why := placeReason(q, registry.KindFixed, &acct, f); why != "" {
			return why
		}
		return fullReason(f.Held)
	}
	if err := registry.CheckNameWith(q.Name, f.Zone, requestOptions(q, &acct, 0)); err != nil {
		return invalidReason(err)
	}
	if f.Exists {
		return msgNameExists
	}
	if f.Approved {
		return reasonApproved
	}
	if f.HeldBack {
		return strings.TrimPrefix(registry.ErrHeldBack.Error(), "registry: ")
	}
	if why := placeReason(q, registry.KindStatic, &acct, f); why != "" {
		return why
	}
	return fullReason(f.Held)
}

// judgeUnlisted judges a request with no name: an unlisted portal of the
// asking account under the machine's wildcard, with a random name the admin
// makes on approval. Not once already approved; the machine has a wildcard;
// the access is not public (L-14); the options are those of an unlisted
// portal with the request's account (registry.CheckOptions); where it leads
// (placeReason, with the request's account as owner); the most names a
// machine holds. It is pure.
func judgeUnlisted(q grant.Request, f requestFacts) string {
	if f.Approved {
		return reasonApproved
	}
	if !f.Wildcard {
		return reasonNoWildcard
	}
	if why := unlistedRefusal(true, q.Mode); why != "" {
		return why
	}
	acct := q.Account
	if err := registry.CheckOptions(registry.KindFixed, requestOptions(q, &acct, 0)); err != nil {
		return invalidReason(err)
	}
	if why := placeReason(q, registry.KindFixed, &acct, f); why != "" {
		return why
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
	f := requestFacts{Zone: zone, Reused: reused, Now: now}
	ns, err := r.reg.ListNames(blue)
	if err != nil {
		return requestFacts{}, err
	}
	var wildAcct *grant.Account
	for _, n := range ns {
		if n.Kind == registry.KindWildcard {
			f.Wildcard, wildAcct = true, n.Account
			f.BlockFirst, f.BlockLast = n.BlockFirst, n.BlockLast
		}
	}
	for _, n := range ns {
		if n.Kind != registry.KindStatic && n.Kind != registry.KindFixed {
			continue
		}
		f.Held++
		same := n.Socket == q.Socket && (q.Socket != "" || n.Port == q.Port)
		if !same {
			continue
		}
		owner := n.Account
		if n.Kind == registry.KindFixed && owner == nil {
			owner = wildAcct
		}
		f.Dests = append(f.Dests, destFact{Kind: n.Kind, Mode: n.Mode, Owner: owner})
	}
	if f.Approved, err = r.reg.HasRequest(blue, q.ID); err != nil {
		return requestFacts{}, err
	}
	if q.Name == "" {
		// An unlisted request: its name is made on approval.
		return f, nil
	}
	if f.Exists, err = r.nameExists(q.Name); err != nil {
		return requestFacts{}, err
	}
	if f.HeldBack, err = r.reg.HeldBackFor(q.Name, blue); err != nil {
		return requestFacts{}, err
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

// uniquePrefix is the shortest start of id, of at least 8 digits, that
// starts no other identifier of others: what `requests` prints, so that what
// it prints names one request among all the admin remembers of the machine.
// It is pure.
func uniquePrefix(id string, others []string) string {
	n := min(8, len(id))
	for _, o := range others {
		if o == id {
			continue
		}
		common := 0
		for common < len(id) && common < len(o) && id[common] == o[common] {
			common++
		}
		n = max(n, min(common+1, len(id)))
	}
	return id[:n]
}

// requestLine is one line of `requests`, with the first 8 digits of the
// identifier (requestLineAs).
func requestLine(blue string, q grant.Request, reason string) string {
	return requestLineAs(blue, idPrefix(q.ID), q, reason)
}

// requestLineAs is one line of `requests`, with id the start of the
// identifier to print: every field that came from a report goes through the
// display rule, and a name and a route's path are shown whole.
func requestLineAs(blue, id string, q grant.Request, reason string) string {
	name, route := shownWhole(q.Name), "-"
	if q.Name == "" {
		name = "unlisted"
	}
	if q.Route != nil {
		route = routeWords(*q.Route)
	}
	line := strings.Join([]string{
		blue + "/" + shownWhole(id), name, leadsTo(q), shown(accessWord(q.Mode)), route,
		shown(q.Account.Name) + ":" + strconv.FormatUint(uint64(q.Account.UID), 10),
		"made " + rfc3339(q.Made),
	}, "\t")
	if reason != "" {
		line += "\tnot valid: " + reason
	}
	return line
}

// leadsTo is where a request leads, cleaned: `port <n>` or `socket <name>`.
func leadsTo(q grant.Request) string {
	if q.Socket != "" {
		return "socket " + shown(q.Socket)
	}
	return "port " + strconv.Itoa(q.Port)
}

// routeWords is a route as `requests` and `approve` print it, cleaned: its
// methods separated by commas, a space, and its path, never cut.
func routeWords(rt grant.Route) string {
	return shown(strings.Join(rt.Methods, ",")) + " " + shownWhole(rt.Path)
}

// lifeWords is the longest life of a key as `approve` prints it: whole days
// as <n>d, other durations as Go writes them, and 0 as never expiring.
func lifeWords(secs int64) string {
	switch {
	case secs == 0:
		return "keys never expire"
	case secs%86400 == 0:
		return strconv.FormatInt(secs/86400, 10) + "d"
	}
	return (time.Duration(secs) * time.Second).String()
}

// approvalLines are the lines `approve` prints before it asks: what it would
// sign, each on its own line, with keyTTL the longest life of a key that
// approving gives (seconds, 0 for none). Every field that came from a report
// goes through the display rule, and every field that will be signed is
// shown.
func approvalLines(blue string, q grant.Request, keyTTL int64) []string {
	portal := "portal: " + shownWhole(q.Name)
	if q.Name == "" {
		portal = "portal: unlisted (a random name will be made)"
	}
	out := []string{
		"machine: " + blue,
		"request: " + shown(q.ID) + ", made " + rfc3339(q.Made),
		"account: " + shown(q.Account.Name) + " (" + strconv.FormatUint(uint64(q.Account.UID), 10) + ")",
		"leads to: " + leadsTo(q),
		portal,
		"access: " + shown(accessWord(q.Mode)),
	}
	if q.Route != nil {
		out = append(out,
			"route: "+routeWords(*q.Route),
			"body limit: "+strconv.FormatInt(q.Route.MaxBody, 10)+" bytes",
		)
	}
	if q.Mode.HasKey() {
		out = append(out, "longest key life: "+lifeWords(keyTTL))
	}
	return out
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

// matchRequest finds the request whose identifier id starts, among the
// identifiers of the report, ids: the index, or the fixed refusal for none
// and for more than one. An identifier the admin remembers for the machine,
// in remembered, counts too, so that a prefix that once named one request
// never names another: more than one distinct identifier that id starts, in
// either, is refused, and one that only remembered holds is none. It is pure.
func matchRequest(id string, ids, remembered []string) (int, string) {
	match := ""
	for _, c := range slices.Concat(ids, remembered) {
		if !strings.HasPrefix(c, id) || c == match {
			continue
		}
		if match != "" {
			return -1, msgManyRequest
		}
		match = c
	}
	at := slices.Index(ids, match)
	if match == "" || at < 0 {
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
	keyTTL := fs.String("key-max-ttl", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	blue, id, why := splitRequestRef(pos[0])
	if why != "" {
		return usageErr(why)
	}
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "key-max-ttl" })
	var ttl int64
	if given {
		secs, err := parseLife(*keyTTL)
		if err != nil {
			return usageErr(msgBadTTL)
		}
		ttl = secs
	}
	skip := *yes
	return parsed{act: func(r *runner) int {
		return r.cmdApprove(blue, id, approveFlags{skip: skip, ttlGiven: given, ttl: ttl})
	}}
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
			type row struct {
				q      grant.Request
				reason string
			}
			var rows []row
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
				rows = append(rows, row{q, judgeRequest(q, f)})
			}
			// Each row's identifier is printed as far as it must be to start
			// no other identifier of the report or remembered for the
			// machine (matchRequest).
			ids, err := r.reg.RememberedRequests(p.blue.Name)
			if err != nil {
				return r.regErr(err)
			}
			for _, q := range p.report.Requests {
				ids = append(ids, q.ID)
			}
			for _, w := range rows {
				r.say("%s", requestLineAs(p.blue.Name, uniquePrefix(w.q.ID, ids), w.q, w.reason))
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
// request with identifier id in the newest valid report of blue blue; a
// prefix must start no other identifier of that report or of those the
// registry remembers for the machine (matchRequest).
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
		remembered, err := r.reg.RememberedRequests(b.Name)
		if err != nil {
			return q, red, r.regErr(err), false
		}
		i, why := matchRequest(id, ids, remembered)
		if why != "" {
			return q, red, r.fail(why), false
		}
		return p.report.Requests[i], red, code, true
	}
	return q, red, r.fail(msgNoRequest), false
}

// approveFlags are the options of `approve`: skip is --yes, and ttl the
// longest life of a key in seconds that --key-max-ttl gave, if ttlGiven.
type approveFlags struct {
	skip     bool
	ttlGiven bool
	ttl      int64
}

// cmdApprove does what `open` does with the request's values. After every
// check that can refuse the request has passed it says what it would sign and,
// unless --yes, asks; only y or yes goes on.
func (r *runner) cmdApprove(blue, id string, fl approveFlags) int {
	q, red, code, ok := r.requestOf(blue, id, true)
	if !ok {
		return code
	}
	if len(id) < len(q.ID) {
		// A request listed before it was dismissed is approved only by its
		// full identifier, never by a prefix (L-11).
		dismissed, err := r.reg.DismissedRequests(blue)
		if err != nil {
			return r.regErr(err)
		}
		if slices.Contains(dismissed, q.ID) {
			return r.fail(msgDismissedPrefix)
		}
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
	if fl.ttlGiven && !q.Mode.HasKey() {
		fmt.Fprintln(r.env.Stderr, "portalgun: "+msgTTLNeedsKey)
		return exitUsage
	}
	acct := q.Account
	via := " by approval of request " + q.ID
	if q.Name == "" {
		// An unlisted portal records the request (R-3) and so needs format
		// 2: the format refusals come before the question, as every other
		// refusal does, and are checked again before anything is recorded.
		b, err := r.reg.GetBlue(blue)
		if err != nil {
			return r.regErr(err)
		}
		row := registry.Name{Blue: blue, Kind: registry.KindFixed, Mode: q.Mode, Door: true, Account: &acct, RequestID: q.ID}
		if why, err := r.refuseNewNeed(b.Name, row); err != nil {
			return r.regErr(err)
		} else if why != "" {
			return r.fail(why)
		}
	}
	for _, line := range approvalLines(blue, q, fl.ttl) {
		r.say("%s", line)
	}
	if !fl.skip {
		io.WriteString(r.env.Stdout, msgQuestion)
		answer := r.readAnswer()
		if !strings.HasSuffix(answer, "\n") || !r.stdinTerminal() {
			// A terminal echoes a line typed and its end; nothing else does,
			// nor the end of input, and what follows begins on a line of
			// its own.
			io.WriteString(r.env.Stdout, "\n")
		}
		if !isYes(answer) {
			r.warn(msgNotApproved)
			return exitFail
		}
	}
	switch {
	case q.Name == "":
		return r.addUnlisted(blue, requestOptions(q, &acct, fl.ttl), via)
	case f.Under != nil:
		return r.addFixed(q.Name, requestOptions(q, nil, fl.ttl), via)
	}
	return r.addName(q.Name, blue, requestOptions(q, &acct, fl.ttl), via)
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

// stdinTerminal reports whether standard input is a terminal, which echoes
// what is typed: a character device.
func (r *runner) stdinTerminal() bool {
	f, ok := r.env.Stdin.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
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
	r.logAction("dismiss " + blue + "/" + q.ID)
	r.say("request %s dismissed", q.ID)
	return code
}
