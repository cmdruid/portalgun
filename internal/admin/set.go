package admin

import (
	"flag"
	"fmt"
	"strconv"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of `set` (SPEC §9, "Proposed for phase P", P-B2 to
// P-B10). None repeats what the operator typed.
const (
	msgSetNeedsChange   = "set needs --to, --route, --no-route or --max-body"
	msgSetRouteApart    = "--route and --no-route go apart"
	msgSetNoRouteBody   = "--no-route takes no --max-body"
	msgSetWildcard      = "refused: a machine's wildcard has no destination; set changes a portal"
	msgSetNoRoute       = "refused: this portal has no route; give --route with --max-body"
	msgSetSessionsEnd   = "every session of this portal ends when the machine takes the new grant; its links stay"
	msgSetKeyReachesNew = "1 key made for the old destination is now sent to the new one; remove it if the new service must not see it (key revoke)"
	msgSetKeysReachNewF = "%d keys made for the old destination are now sent to the new one; remove those the new service must not see (key revoke)"
)

// keysReachNew is set's warning that n keys of a restricted portal now reach
// its new destination (P-B10), in the singular for one. It is pure.
func keysReachNew(n int) string {
	if n == 1 {
		return msgSetKeyReachesNew
	}
	return fmt.Sprintf(msgSetKeysReachNewF, n)
}

// setChange is what `set` was asked to change: the destination (to), the
// route (route, or noRoute to remove it), and the route's largest body.
type setChange struct {
	to      bool
	port    int
	socket  string
	route   *grant.Route // the new route, its body defaultMaxBody or maxBody
	noRoute bool
	maxBody *int64 // given with or without --route
}

// parseSet reads `set <portal> [--to <socket path | port>] [--route
// <METHODS>:<path> | --no-route] [--max-body <bytes>]` (SPEC §9, "Proposed
// for phase P", P-B2): at least one flag; --route and --no-route apart,
// --route once, --no-route without --max-body. The values are read with
// open's words: --to as open's destination, --route and --max-body as open's.
func parseSet(rest []string) parsed {
	fs := newFlagSet("set")
	to := fs.String("to", "", "")
	var routes listFlag
	fs.Var(&routes, "route", "")
	noRoute := fs.Bool("no-route", false, "")
	maxBody := fs.String("max-body", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case !given["to"] && len(routes) == 0 && !*noRoute && !given["max-body"]:
		return usageErr(msgSetNeedsChange)
	case len(routes) > 0 && *noRoute:
		return usageErr(msgSetRouteApart)
	case len(routes) > 1:
		return usageErr(msgRouteOnce)
	case *noRoute && given["max-body"]:
		return usageErr(msgSetNoRouteBody)
	}
	var c setChange
	if given["to"] {
		port, socket, why := parseDest(*to)
		if why != "" {
			return usageErr(why)
		}
		c.to, c.port, c.socket = true, port, socket
	}
	if given["max-body"] {
		n, err := strconv.ParseInt(*maxBody, 10, 64)
		if err != nil {
			return usageErr(msgMaxBodyNumber)
		}
		c.maxBody = &n
	}
	if len(routes) == 1 {
		methods, path, okRoute := parseRoute(routes[0])
		if !okRoute {
			return usageErr(msgBadRoute)
		}
		c.route = &grant.Route{Path: path, Methods: methods, MaxBody: defaultMaxBody}
		if c.maxBody != nil {
			c.route.MaxBody = *c.maxBody
		}
	}
	c.noRoute = *noRoute
	portal := pos[0]
	return parsed{act: func(r *runner) int { return r.cmdSet(portal, c) }}
}

// setOptions is the options of n after change c (P-B3): --to replaces the
// destination; --route the route, --no-route removes it; --max-body alone
// changes the largest body of the route held, and ok is false when n has
// none. The access and the unlisted mark are n's. It is pure.
func setOptions(n registry.Name, c setChange) (o registry.NameOptions, ok bool) {
	o = registry.NameOptions{Access: n.Access, Port: n.Port, Socket: n.Socket, Route: n.Route, Unlisted: n.Unlisted}
	if c.to {
		o.Port, o.Socket = c.port, c.socket
	}
	switch {
	case c.route != nil:
		o.Route = c.route
	case c.noRoute:
		o.Route = nil
	case c.maxBody != nil:
		if n.Route == nil {
			return registry.NameOptions{}, false
		}
		rt := *n.Route
		rt.MaxBody = *c.maxBody
		o.Route = &rt
	}
	return o, true
}

// cmdSet is `set`: it changes a portal in place, keeping its name, access,
// keys, links and certificate (SPEC §6, "Proposed for phase P", P-B1). The
// argument is resolved as close resolves it (P-B4). A change to nothing is
// said and nothing is recorded or pushed (P-B6); a pending portal changes
// with no push (P-B7); an active one is signed and pushed (P-B8). Either way
// it says what open says of the portal's access and destination. On a
// restricted portal whose destination changes, standard error says that its
// sessions end and how many of its keys now reach the new destination
// (P-B10).
func (r *runner) cmdSet(arg string, c setChange) int {
	n, code, ok := r.portalNamed(arg, false)
	if !ok {
		return code
	}
	if n.Kind == registry.KindWildcard {
		return r.fail(msgSetWildcard)
	}
	if n.Kind == registry.KindWildPortal && (c.route != nil || c.noRoute || c.maxBody != nil) {
		return r.fail("refused: " + msgWildRoute)
	}
	o, ok := setOptions(n, c)
	if !ok {
		return r.fail(msgSetNoRoute)
	}
	changed, err := r.reg.SetOptions(n.Name, o, r.now())
	if err != nil {
		return r.regErr(err)
	}
	if !changed {
		r.say("portal %s unchanged", n.Name)
		return exitOK
	}
	r.logAction("set " + n.Name)
	now, err := r.reg.GetName(n.Name)
	if err != nil {
		return r.regErr(err)
	}
	keys, links, err := r.credCounts(now)
	if err != nil {
		return r.regErr(err)
	}
	if now.Access.Restricted() && now.Dest != n.Dest {
		if links > 0 {
			r.warn(msgSetSessionsEnd)
		}
		if keys > 0 {
			r.warn(keysReachNew(keys))
		}
	}
	if now.State != registry.StateActive {
		r.say("portal %s changed; it is pending until verify", now.Name)
		r.setNote(now, keys+links)
		return exitOK
	}
	r.say("portal %s changed", now.Name)
	r.say("%s", listLine(now, keys, links))
	r.setNote(now, keys+links)
	b, err := r.reg.GetBlue(now.Blue)
	if err != nil {
		return r.regErr(err)
	}
	return r.signAndPush(b.Red)
}

// setNote is what set says after a change: the notes open gives, except
// that a portal whose access list holds something is not told the list is
// empty; it gets only what its destination asks of the machine.
func (r *runner) setNote(n registry.Name, credentials int) {
	if credentials == 0 {
		r.accessNote(n)
		return
	}
	r.destNote(n)
}

// credCounts is how many keys and links the registry holds for portal n.
func (r *runner) credCounts(n registry.Name) (keys, links int, err error) {
	ks, err := r.reg.PortalCredentials(n.Name, registry.CredentialKey)
	if err != nil {
		return 0, 0, err
	}
	ls, err := r.reg.PortalCredentials(n.Name, registry.CredentialLink)
	if err != nil {
		return 0, 0, err
	}
	return len(ks), len(ls), nil
}
