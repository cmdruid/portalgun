package bluecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// The lines of `ask` (SPEC §6, "A name's account" and "Proposed for phase
// M").
const (
	registerPendingEnd  = "; it lapses in seven days unless approved or withdrawn first"
	cancelNotSaved      = "the service could not save the withdrawal, so the request is still pending"
	registerNotSaved    = "the service could not save the request, so none was made"
	registerPortNotMe   = "only the account whose service takes connections on that port can ask for a portal for it: the socket that takes blue's own connection to 127.0.0.1 on that port must be the account's"
	registerSocketNotMe = "only the account whose service is listening on that socket in the sockets directory, with the file its own and open to portal-blue's group, can ask for a portal for it"
	registerSocketNamed = "a socket asked for must be named after the account that asks, <account> or <account>-<more>, and not after a longer account's name"
	registerAskedFor    = "that portal, or a portal for the same destination by this account, has already been asked for, and the request is pending: withdraw this account's own with portal-blue ask --cancel <id>, or wait for the admin"
	registerNoWildcard  = "this machine has no wildcard for unlisted portals: ask the admin"
)

// The fixed refusals of `ask` that are not the service's (phase L, L-21;
// phase M, C-5).
const (
	askTooManyLabels  = "--name takes one label, or two for a portal under the wildcard"
	askRestart        = "the service does not say its zone, so it is an older version: restart portal-blue (systemctl restart portal-blue) and ask again"
	askOldService     = "the service does not understand this request, so it is an older version: restart portal-blue (systemctl restart portal-blue) and ask again"
	askNotValid       = "that is not a valid portal"
	askUnlistedPublic = "an unlisted portal cannot have public access: an unlisted name is not a credential"
	askRouteNeeded    = "--route is needed with an access that has key: <METHOD>[,<METHOD>...]:<path>"
	askRouteUnwanted  = "--route and --max-body go with an access that has key"
	askRouteBad       = "--route is one or more of DELETE, GET, HEAD, OPTIONS, PATCH, POST and PUT joined by commas, then a colon and a path that begins with a slash"
	askBadTo          = "--to is port:<n>, with n from 1024 to 65535, or socket:<name>"
	askBadMaxBody     = "--max-body is a number of bytes from 0 to 16777216"
	askBadCancel      = "--cancel takes the first 8 or more digits of a request's identifier, in lower-case hexadecimal, as `portal-blue portals` prints them"
	askCancelMiss     = "no single pending request of this account matches that: give 8 or more digits of its identifier as `portal-blue portals` prints them"
)

// defaultMaxBody is the body limit of a key route when --max-body is not
// given: one mebibyte.
const defaultMaxBody = 1048576

// registerRefusal is the line `ask` prints for a refusal.
func registerRefusal(reason string, cancel bool) string {
	switch reason {
	case control.ReasonNotAllowed:
		return "this account may not ask for a portal: root, nobody, the service's own account and an account without exactly one entry in the account file cannot"
	case control.ReasonPortNotYours:
		return registerPortNotMe
	case control.ReasonPortNotAllowed:
		return "the port must be from 1024 to 65535: a privileged port cannot be asked for"
	case control.ReasonNameNotAllowed:
		return "that portal cannot be asked for: it must be one label directly under this machine's zone, or for the wildcard's account one label under the wildcard, not reserved, not shaped like an unlisted portal's name, and not a portal the machine already has"
	case control.ReasonNameAskedFor:
		return registerAskedFor
	case control.ReasonTooManyRequests:
		return "too many requests are pending: at most four for an account and sixteen in all"
	case control.ReasonNoSuchRequest:
		return "this account has no pending request with that identifier"
	case control.ReasonUnlistedPublic:
		return askUnlistedPublic
	case control.ReasonRouteNotAllowed:
		return "the route is not allowed: " + askRouteBad + ", and it goes only with an access that has key"
	case control.ReasonNoWildcard:
		return registerNoWildcard
	case control.ReasonSocketNotAllowed:
		return "that socket name is not valid: lower-case letters, digits and hyphens, at most 63 bytes, not starting or ending with a hyphen"
	case control.ReasonSocketNotYours:
		return registerSocketNotMe
	case control.ReasonSocketNotNamed:
		return registerSocketNamed
	case control.ReasonNotUnderstood:
		return askOldService
	case control.ReasonNotSaved:
		if cancel {
			return cancelNotSaved
		}
		return registerNotSaved
	}
	return "the service refused: " + clean(reason)
}

// parsePort reads a port from 1 to 65535 written in digits only, without a
// leading zero.
func parsePort(s string) (int, bool) {
	n, ok := parseCount(s)
	if !ok || n > 65535 {
		return 0, false
	}
	return int(n), true
}

// askLabels says whether arg is one label or two labels joined by a dot,
// none empty: what `ask` takes for a portal (the zone is the service's).
// It does not judge the labels themselves.
func askLabels(arg string) bool {
	parts := strings.Split(arg, ".")
	if len(parts) > 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
	}
	return true
}

// askPortal is the portal that `ask` asks for: arg, one or two labels, and
// the zone. ok is false if the whole is not a valid name in its one
// spelling. It is a pure function.
func askPortal(arg, zone string) (names.Name, bool) {
	if !askLabels(arg) || zone == "" {
		return names.Name{}, false
	}
	full := arg + "." + zone
	n, err := names.Parse(full)
	if err != nil || n.String() != full {
		return names.Name{}, false
	}
	return n, true
}

// parseRoute reads `--route <METHODS>:<path>` as the admin's `open` does:
// the text before the first colon is the comma-separated methods, the rest
// the path. Both are needed. It judges nothing else.
func parseRoute(s string) (methods []string, path string, ok bool) {
	ms, path, found := strings.Cut(s, ":")
	if !found || ms == "" || path == "" {
		return nil, "", false
	}
	return strings.Split(ms, ","), path, true
}

// askRoute is the route that --route and --max-body make for an access:
// the methods put in order and made unique, then judged by
// grant.CheckRoute. ok is false for a route that the service would refuse.
func askRoute(s string, maxBody int64, m grant.Mode) (*grant.Route, bool) {
	methods, path, ok := parseRoute(s)
	if !ok {
		return nil, false
	}
	slices.Sort(methods)
	methods = slices.Compact(methods)
	r := &grant.Route{Path: path, Methods: methods, MaxBody: maxBody}
	if grant.CheckRoute(m, r) != nil {
		return nil, false
	}
	return r, true
}

// parseBytes reads --max-body: digits only, no leading zero except for 0
// itself, at most grant.MaxRouteBody.
func parseBytes(s string) (int64, bool) {
	if s == "" || len(s) > 8 || (s[0] == '0' && len(s) > 1) {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int64(s[i]-'0')
	}
	return n, n <= grant.MaxRouteBody
}

// validIDPrefix says whether s is 8 to 32 lower-case hexadecimal digits.
func validIDPrefix(s string) bool {
	if len(s) < 8 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// matchRequest selects the pending request whose identifier begins with
// prefix among list, the caller's own. ok is false for none and for more
// than one alike. It is a pure function.
func matchRequest(prefix string, list []control.PendingInfo) (id string, ok bool) {
	for _, q := range list {
		if q.ID != "" && strings.HasPrefix(q.ID, prefix) {
			if id != "" {
				return "", false
			}
			id = q.ID
		}
	}
	return id, id != ""
}

// refuseUsage prints a fixed line for an argument that cannot be used and
// returns the usage exit status.
func refuseUsage(stderr io.Writer, line string) int {
	fmt.Fprintln(stderr, programName+": "+line)
	return exitUsage
}

// cmdAsk is `portal-blue ask --to port:<n>|socket:<name> --access
// public|link|key|link+key [--name <label>] [--route <M>:<path>]
// [--max-body <bytes>]`, which asks the service for a portal (unlisted
// without --name) for a service this account runs, and `portal-blue ask
// --cancel <id>`, which withdraws one of the account's own pending
// requests by 8 or more digits of its identifier.
func cmdAsk(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("ask")
	socket := fl.String("control", DefaultSocket, "")
	nameFlag := fl.String("name", "", "")
	toFlag := fl.String("to", "", "")
	accessFlag := fl.String("access", "", "")
	routeFlag := fl.String("route", "", "")
	maxBodyFlag := fl.String("max-body", "", "")
	cancelFlag := fl.String("cancel", "", "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return usageOf(stderr, "ask")
	}
	given := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if given["cancel"] {
		if given["name"] || given["to"] || given["access"] || given["route"] || given["max-body"] {
			return usageOf(stderr, "ask")
		}
		if !validIDPrefix(*cancelFlag) {
			return refuseUsage(stderr, askBadCancel)
		}
		return askCancel(ctx, *socket, *cancelFlag, stdout, stderr)
	}
	if !given["to"] || !given["access"] || (given["name"] && *nameFlag == "") {
		return usageOf(stderr, "ask")
	}
	port, sock := 0, ""
	if rest, isSocket := strings.CutPrefix(*toFlag, "socket:"); isSocket {
		if !grant.ValidSocketName(rest) {
			return refuseUsage(stderr, askBadTo)
		}
		sock = rest
	} else {
		rest, isPort := strings.CutPrefix(*toFlag, "port:")
		var ok bool
		if port, ok = parsePort(rest); !isPort || !ok || port < 1024 {
			return refuseUsage(stderr, askBadTo)
		}
	}
	mode, ok := accessMode(*accessFlag)
	if !ok {
		return usageOf(stderr, "ask")
	}
	unlisted := !given["name"]
	if unlisted && mode == control.ModeOpen {
		return refuseUsage(stderr, askUnlistedPublic)
	}
	var route *grant.Route
	if grant.Mode(mode).HasKey() {
		if !given["route"] {
			return refuseUsage(stderr, askRouteNeeded)
		}
		maxBody := int64(defaultMaxBody)
		if given["max-body"] {
			if maxBody, ok = parseBytes(*maxBodyFlag); !ok {
				return refuseUsage(stderr, askBadMaxBody)
			}
		}
		if route, ok = askRoute(*routeFlag, maxBody, grant.Mode(mode)); !ok {
			return refuseUsage(stderr, askRouteBad)
		}
	} else if given["route"] || given["max-body"] {
		return refuseUsage(stderr, askRouteUnwanted)
	}
	var n names.Name
	if !unlisted {
		if !askLabels(*nameFlag) {
			return fail(stderr, askTooManyLabels)
		}
		list, code := fetchPortals(ctx, *socket, stderr)
		if code >= 0 {
			return code
		}
		if list.Zone == "" {
			return fail(stderr, askRestart)
		}
		if n, ok = askPortal(*nameFlag, list.Zone); !ok {
			return fail(stderr, askNotValid)
		}
	}
	out, code := callLink(ctx, *socket, control.RegisterRequestFor(n, port, sock, mode, route), stderr)
	if code >= 0 {
		return code
	}
	r, err := control.ParseRegistered(out)
	if err != nil {
		return answerFailed(out, false, stderr)
	}
	what := "an unlisted portal"
	if !unlisted {
		what = n.String()
	}
	fmt.Fprintf(stdout, "requested %s: %s\n", what, r.Registered)
	fmt.Fprintf(stderr, "the admin must approve this request before the portal is served: the admin sees it with `portalgun requests` and approves it with `portalgun approve <machine>/%s`%s\n", clean(r.Registered[:8]), registerPendingEnd)
	return exitOK
}

// askCancel withdraws the caller's own pending request that prefix names,
// found in the service's answer to `pending` (only the caller's own).
func askCancel(ctx context.Context, socket, prefix string, stdout, stderr io.Writer) int {
	out, code := callLink(ctx, socket, control.PendingListRequest(), stderr)
	if code >= 0 {
		return code
	}
	p, err := control.ParsePending(out)
	if err != nil {
		if r, rerr := control.ParseRefusal(out); rerr == nil && r.Refused == control.ReasonNotUnderstood {
			return fail(stderr, askOldService)
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	id, ok := matchRequest(prefix, p.Requests)
	if !ok {
		return fail(stderr, askCancelMiss)
	}
	out, code = callLink(ctx, socket, control.RegisterCancelByIDRequest(id), stderr)
	if code >= 0 {
		return code
	}
	if _, err := control.ParseCancelled(out); err != nil {
		return answerFailed(out, true, stderr)
	}
	fmt.Fprintf(stdout, "request %s withdrawn\n", id[:8])
	return exitOK
}

// answerFailed prints the line for an answer that is not the one wanted: a
// refusal's sentence, or that the answer is not in the accepted form.
func answerFailed(out []byte, cancel bool, stderr io.Writer) int {
	if r, err := control.ParseRefusal(out); err == nil {
		return fail(stderr, registerRefusal(r.Refused, cancel))
	}
	return fail(stderr, "the service's answer is not in the accepted form")
}

// registerAnswer asks blue for a portal as the caller the kernel named, and
// answers with the request's identifier or the refusal blue's error maps
// to. Every register request goes through blue's Ask, an old-shaped one (a
// name, a port, open or link, no route) too: Ask judges it by Register's
// rules in Register's order, and adds only phase M's rule that an account
// has at most one pending request for each destination. So a request is
// judged by one set of rules whichever portal-blue sent it.
func registerAnswer(b *blue.Blue, c control.Caller, r control.Request) []byte {
	id, err := b.Ask(c.UID, blue.AskSpec{Name: r.Name, Port: r.Port, Socket: r.Socket, Mode: grant.Mode(r.Mode), Route: r.Route})
	if err != nil {
		return requestRefusalFor(err)
	}
	return answer((&control.Registered{Registered: id}).Marshal())
}

// cancelAnswer withdraws a request as the caller the kernel named: by its
// identifier when the request gives one, else by its name (as an older
// portal-blue asks).
func cancelAnswer(b *blue.Blue, c control.Caller, r control.Request) []byte {
	var err error
	if r.ID != "" {
		err = b.CancelRequestByID(c.UID, r.ID)
	} else {
		err = b.CancelRequest(c.UID, r.Name)
	}
	if err != nil {
		return requestRefusalFor(err)
	}
	return answer((&control.Cancelled{Cancelled: true}).Marshal())
}

// requestRefusalFor is the refusal that an error of blue's register and
// register-cancel maps to; an error it does not know gets no answer.
func requestRefusalFor(err error) []byte {
	switch {
	case errors.Is(err, blue.ErrRequestNotAllowed):
		return refusal(control.ReasonNotAllowed)
	case errors.Is(err, blue.ErrRequestMode):
		return refusal(control.ReasonNotUnderstood)
	case errors.Is(err, blue.ErrRequestName):
		return refusal(control.ReasonNameNotAllowed)
	case errors.Is(err, blue.ErrRequestPort):
		return refusal(control.ReasonPortNotAllowed)
	case errors.Is(err, blue.ErrPortNotYours):
		return refusal(control.ReasonPortNotYours)
	case errors.Is(err, blue.ErrNameAskedFor):
		return refusal(control.ReasonNameAskedFor)
	case errors.Is(err, blue.ErrTooManyRequests):
		return refusal(control.ReasonTooManyRequests)
	case errors.Is(err, blue.ErrRequestNotSaved):
		return refusal(control.ReasonNotSaved)
	case errors.Is(err, blue.ErrNoSuchRequest):
		return refusal(control.ReasonNoSuchRequest)
	case errors.Is(err, blue.ErrRequestUnlistedPublic):
		return refusal(control.ReasonUnlistedPublic)
	case errors.Is(err, blue.ErrRequestRoute):
		return refusal(control.ReasonRouteNotAllowed)
	case errors.Is(err, blue.ErrRequestNoWildcard):
		return refusal(control.ReasonNoWildcard)
	case errors.Is(err, blue.ErrRequestSocket):
		return refusal(control.ReasonSocketNotAllowed)
	case errors.Is(err, blue.ErrSocketNotNamed):
		return refusal(control.ReasonSocketNotNamed)
	case errors.Is(err, blue.ErrSocketNotYours):
		return refusal(control.ReasonSocketNotYours)
	}
	return nil
}
