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
)

// judgeRequest is the admin's judgement of a request: "" if it could be
// approved as it stands, else the fixed reason it could not. It applies the
// rules `name add` applies to what an operator types, by the registry's own
// check of a name's values and place (zone is the zone of the portal's red
// portal), and then whether the name exists already. It is pure: it looks at
// no file, and the reason never holds any part of the request.
func judgeRequest(q grant.Request, zone string, exists bool) string {
	acct := q.Account
	if err := registry.CheckName(q.Name, zone, q.Mode, q.Port, &acct); err != nil {
		return strings.TrimPrefix(err.Error(), registry.ErrInvalid.Error()+": ")
	}
	if exists {
		return msgNameExists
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
		switch rr.state {
		case readFailed:
			r.warn("red " + rr.red.Name + ": could not be read back")
			code = exitFail
		case readUnusable:
			r.warn("red " + rr.red.Name + ": gave no usable status")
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
				if slices.Contains(dismissed, q.ID) {
					continue
				}
				exists, err := r.nameExists(q.Name)
				if err != nil {
					return r.regErr(err)
				}
				r.say("%s", requestLine(p.blue.Name, q, judgeRequest(q, rr.red.Zone, exists)))
			}
		}
	}
	return code
}

func (r *runner) warn(text string) { r.env.Stderr.Write([]byte(text + "\n")) }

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

// requestOf reads the newest valid report of blue portal blue, as `status`
// does, and finds the request with identifier id in it. It returns the
// request and the zone, or the exit status of the refusal it printed.
func (r *runner) requestOf(blue, id string) (grant.Request, registry.Red, int) {
	b, err := r.reg.GetBlue(blue)
	if errors.Is(err, registry.ErrNotFound) {
		return grant.Request{}, registry.Red{}, r.fail(msgNoPortal)
	} else if err != nil {
		return grant.Request{}, registry.Red{}, r.regErr(err)
	}
	red, err := r.reg.GetRed(b.Red)
	if err != nil {
		return grant.Request{}, registry.Red{}, r.regErr(err)
	}
	rr, err := r.readBack(red)
	if err != nil {
		return grant.Request{}, registry.Red{}, r.regErr(err)
	}
	for _, p := range rr.portals {
		if p.blue.Name != b.Name {
			continue
		}
		if p.report == nil {
			return grant.Request{}, red, r.fail(msgNoReport)
		}
		for _, q := range p.report.Requests {
			if q.ID == id {
				return q, red, exitOK
			}
		}
	}
	return grant.Request{}, red, r.fail(msgNoRequest)
}

// cmdRequestApprove does what `name add` does with the request's values.
func (r *runner) cmdRequestApprove(blue, id string) int {
	q, red, code := r.requestOf(blue, id)
	if code != exitOK {
		return code
	}
	exists, err := r.nameExists(q.Name)
	if err != nil {
		return r.regErr(err)
	}
	if reason := judgeRequest(q, red.Zone, exists); reason != "" {
		return r.fail(msgReqNotValid + reason)
	}
	acct := q.Account
	return r.addName(q.Name, blue, q.Mode, q.Port, &acct, " by approval of request "+q.ID)
}

// cmdRequestDismiss stops a request being shown. Dismissing twice is not an
// error.
func (r *runner) cmdRequestDismiss(blue, id string) int {
	if _, _, code := r.requestOf(blue, id); code != exitOK {
		return code
	}
	if err := r.reg.DismissRequest(blue, id, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("request dismiss " + blue + " " + id)
	r.say("request %s dismissed", id)
	return exitOK
}
