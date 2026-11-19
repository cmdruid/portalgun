package admin

import (
	"errors"
	"flag"
	"slices"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of the portal commands (SPEC §9, "Proposed for phase L"
// and "Proposed for phase N"). None repeats what the operator typed.
const (
	msgBadSocket       = "a socket is named by its plain absolute path, at most 256 bytes"
	msgBadPort         = "a port is a number from 1 to 65535"
	msgBadDest         = "the destination is a socket's absolute path or a port number"
	msgOpenBoth        = "--open and --restricted go apart: give --open, or nothing for a restricted portal"
	msgRouteOnce       = "--route is given once"
	msgBadRoute        = "--route is <METHOD>[,<METHOD>...]:<path>, with both the methods and the path"
	msgMaxBodyRoute    = "--max-body goes with --route"
	msgMaxBodyNumber   = "--max-body is a number of bytes"
	msgOpenNeedsName   = "--open needs --name: an unlisted name is not a credential"
	msgNameShape       = "--name is one label, or two labels for a portal under the machine's wildcard, and never holds the zone"
	msgNoMatch         = "refused: no portal matches"
	msgManyMatch       = "refused: more than one portal matches; give more of the name"
	msgWildcardMachine = "refused: a portal under a wildcard is opened on the wildcard's machine, and the machine given is another"
	msgRevokeOne       = "revoke takes exactly one of --keys, --links and --all"
	msgNothingToRevoke = "refused: this portal has no keys or links to end"
	// What `open` and `status` say of a port and of a socket (SPEC §6,
	// "Proposed for phase N").
	msgPortLine   = "Any local account on that machine can reach this port directly, without a key or a link, and can take the port while the service is down; deploy/README.md shows how to give a TCP-only service a socket."
	msgSocketLine = "portal-blue on that machine must reach this socket: give it access to that socket and to nothing else (deploy/README.md has the recipes). `portalgun status` shows why a socket is not served."
	// What `open` says of each state (SPEC §6, "Proposed for phase O").
	msgOpenNote       = "Warning: once the portal is active, a service that trusts local callers is exposed to the whole internet."
	msgRestrictedNote = "Restricted: once the portal is active, only a request with a key of its access list, or a session of one of its links, reaches the service. The list is empty: the portal serves no one until a key or a link is added."
)

// stateWord is the word every listing prints for a portal's access (SPEC
// §6, "Proposed for phase O"): open or restricted.
func stateWord(n registry.Name) string {
	if n.Access.Restricted() {
		return "restricted"
	}
	return "open"
}

// parseDest reads the destination of `open`: one that begins with / is a
// socket's path, one of digits is a port from 1 to 65535 with no leading
// zero. It returns the fixed usage text when it is neither.
func parseDest(s string) (port int, socket, why string) {
	switch {
	case strings.HasPrefix(s, "/"):
		if !grant.ValidSocketPath(s) {
			return 0, "", msgBadSocket
		}
		return 0, s, ""
	case s == "":
		return 0, "", msgBadDest
	}
	digits := strings.TrimLeft(s, "+-")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, "", msgBadDest
	}
	n, err := strconv.Atoi(s)
	if digits != s || s[0] == '0' || err != nil || n < 1 || n > 65535 {
		return 0, "", msgBadPort
	}
	return n, "", ""
}

// parseRoute reads `--route <METHODS>:<path>`: the text before the first
// colon is the comma-separated methods, the rest the path. Both are needed.
func parseRoute(s string) (methods []string, path string, ok bool) {
	ms, path, found := strings.Cut(s, ":")
	if !found || ms == "" || path == "" {
		return nil, "", false
	}
	return strings.Split(ms, ","), path, true
}

// listFlag collects the values of a flag given any number of times.
type listFlag []string

func (l *listFlag) String() string     { return "" }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// splitName reads `--name`: one label, or two (the second the wildcard's).
func splitName(name string) (label, wildcard string, ok bool) {
	parts := strings.Split(name, ".")
	if slices.Contains(parts, "") {
		return "", "", false
	}
	switch len(parts) {
	case 1:
		return parts[0], "", true
	case 2:
		return parts[0], parts[1], true
	}
	return "", "", false
}

// parseOpen reads `open <machine> <socket path | port> [--open |
// --restricted] [--name <label>[.<wildcard label>]] [--route
// <METHODS>:<path>] [--max-body <bytes>]`: it makes a portal (SPEC §6,
// "Proposed for phase O"). The portal is restricted unless --open is given;
// --open needs --name, since an unlisted name is not a credential; both
// flags at once are a usage error. The route is optional on either state,
// and --max-body goes only with it.
func parseOpen(rest []string) parsed {
	fs := newFlagSet("open")
	open := fs.Bool("open", false, "")
	restricted := fs.Bool("restricted", false, "")
	var routes listFlag
	fs.Var(&routes, "route", "")
	name := fs.String("name", "", "")
	maxBody := fs.String("max-body", "", "")
	wildcard := fs.String("wildcard", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 2 {
		return usageErr("")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	machine := pos[0]
	port, socket, why := parseDest(pos[1])
	if why != "" {
		return usageErr(why)
	}
	if given["wildcard"] {
		if why := wildPortalUsage(*open, *restricted, given, *wildcard); why != "" {
			return usageErr(why)
		}
		o := registry.NameOptions{Access: grant.AccessOpen, Port: port, Socket: socket}
		label := *wildcard
		return parsed{act: func(r *runner) int { return r.openWildPortal(machine, label, o) }}
	}
	switch {
	case *open && *restricted:
		return usageErr(msgOpenBoth)
	case *open && !given["name"]:
		return usageErr(msgOpenNeedsName)
	case len(routes) > 1:
		return usageErr(msgRouteOnce)
	case len(routes) == 0 && given["max-body"]:
		return usageErr(msgMaxBodyRoute)
	}
	access := grant.AccessRestricted
	if *open {
		access = grant.AccessOpen
	}
	label, wildLabel := "", ""
	unlisted := !given["name"]
	if !unlisted {
		var okName bool
		if label, wildLabel, okName = splitName(*name); !okName {
			return usageErr(msgNameShape)
		}
	}
	o := registry.NameOptions{Access: access, Port: port, Socket: socket}
	if len(routes) == 1 {
		methods, path, okRoute := parseRoute(routes[0])
		if !okRoute {
			return usageErr(msgBadRoute)
		}
		rt := grant.Route{Path: path, Methods: methods, MaxBody: defaultMaxBody}
		if given["max-body"] {
			n, err := strconv.ParseInt(*maxBody, 10, 64)
			if err != nil {
				return usageErr(msgMaxBodyNumber)
			}
			rt.MaxBody = n
		}
		o.Route = &rt
	}
	if unlisted {
		return parsed{act: func(r *runner) int { return r.addUnlisted(machine, o) }}
	}
	return parsed{act: func(r *runner) int { return r.openNamed(label, wildLabel, machine, o) }}
}

// The usage texts of a wildcard portal (SPEC §6, "Proposed for phase P",
// P-C1, P-C14, with the owner's spelling --wildcard <label>).
const (
	msgWildOpen  = "a wildcard portal is open: give --open with --wildcard <label>"
	msgWildRoute = "--route does not go with a wildcard portal"
	msgWildName  = "--wildcard and --name go apart: a wildcard portal is named by its label"
	msgWildLabel = "--wildcard is one label, lower case, and never holds the zone"
)

// wildPortalUsage judges the flags of `open --wildcard <label>` (P-C1): the
// portal is open, so --open is needed and --restricted refused; it has no
// route, so --route and --max-body are refused; --name goes apart; the label
// is one label of a name. It returns the fixed usage text, or "". It is
// pure.
func wildPortalUsage(open, restricted bool, given map[string]bool, label string) string {
	switch {
	case !open || restricted:
		return msgWildOpen
	case given["route"] || given["max-body"]:
		return msgWildRoute
	case given["name"]:
		return msgWildName
	case !names.ValidLabel(label):
		return msgWildLabel
	}
	return ""
}

// openWildPortal is `open <machine> <destination> --open --wildcard
// <label>` (P-C1, P-C2): the wildcard portal "*.<label>.<zone>", the zone
// that of the machine's gateway, registered pending; it prints the three
// records of a wildcard, which name the account the wildcard's certificate is
// issued under (P-C9), what open says of an open portal and its destination,
// and the next step.
func (r *runner) openWildPortal(machine, label string, o registry.NameOptions) int {
	b, err := r.reg.GetBlue(machine)
	if err != nil {
		return r.regErr(err)
	}
	red, err := r.reg.GetRed(b.Red)
	if err != nil {
		return r.regErr(err)
	}
	name := "*." + label + "." + red.Zone
	if err := r.reg.AddWildcardPortal(name, b.Name, o, r.now()); err != nil {
		return r.regErr(err)
	}
	n, err := r.reg.GetName(name)
	if err != nil {
		return r.regErr(err)
	}
	r.logAction("open " + n.Name + " on " + b.Name)
	r.say("Add these three records:")
	for _, line := range wildcardRecords(n, b) {
		r.say("%s", line)
	}
	r.say("The wildcard portal is pending until `portalgun verify` finds them. Once it is active, every name one label under %s leads to its destination, with the name asked passed on.", strings.TrimPrefix(n.Name, "*."))
	r.accessNote(n)
	r.say("Next: portalgun verify '%s'", n.Name)
	return exitOK
}

// openNamed is `open --name`: the name is <label>.<zone>, or
// <label>.<wildcard label>.<zone> under the machine's wildcard, the zone that
// of the machine's gateway. A name under a wildcard is a fixed name: the
// wildcard decides its machine. Any other name is a named
// portal of the machine.
func (r *runner) openNamed(label, wildLabel, machine string, o registry.NameOptions) int {
	b, err := r.reg.GetBlue(machine)
	if err != nil {
		return r.regErr(err)
	}
	red, err := r.reg.GetRed(b.Red)
	if err != nil {
		return r.regErr(err)
	}
	name := label + "." + red.Zone
	if wildLabel != "" {
		name = label + "." + wildLabel + "." + red.Zone
	}
	w, err := r.reg.WildcardFor(name)
	switch {
	case err == nil:
		if w.Blue != machine {
			return r.fail(msgWildcardMachine)
		}
		return r.addFixed(name, o)
	case !errors.Is(err, registry.ErrNotFound):
		return r.regErr(err)
	}
	return r.addName(name, machine, o)
}

// addName is what `open --name` does with its values: it registers the
// portal as pending, records the action and prints the DNS records, the
// warning or the key and link lines, and what is done next.
func (r *runner) addName(name, blueName string, o registry.NameOptions) int {
	if err := r.reg.AddNameWith(name, blueName, o, r.now()); err != nil {
		return r.regErr(err)
	}
	n, err := r.reg.GetName(name)
	if err != nil {
		return r.regErr(err)
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	red, err := r.reg.GetRed(b.Red)
	if err != nil {
		return r.regErr(err)
	}
	r.logAction("open " + n.Name + " on " + b.Name)
	r.say("Add these two records:")
	r.say("%s. A/AAAA <the same address records as tunnel.%s.>", n.Name, red.Zone)
	r.say("%s", caaLine(n.Name, b.Pair))
	r.say("The portal is pending until `portalgun verify` finds them.")
	r.accessNote(n)
	r.say("Next: portalgun verify %s", n.Name)
	r.sayNextAccess(n)
	return exitOK
}

// accessNote says what the state of a portal means for the service behind
// it, and how a restricted portal's keys and links are made: on this host,
// by the admin (SPEC §6, "Proposed for phase O").
func (r *runner) accessNote(n registry.Name) {
	if n.Unlisted {
		r.say("An unlisted portal is not secret: anyone who learns its name can reach what it leads to, subject to its access list.")
	}
	if n.Access.Restricted() {
		r.say("%s", msgRestrictedNote)
	} else {
		r.say("%s", msgOpenNote)
	}
	r.destNote(n)
}

// destNote says what a portal's destination asks of the machine: access to
// a socket for portal-blue, or, for a restricted portal on a port, that any
// local account reaches the port.
func (r *runner) destNote(n registry.Name) {
	switch {
	case n.Dest.Kind == registry.DestSocket:
		r.say("%s", msgSocketLine)
	case n.Access.Restricted():
		r.say("%s", msgPortLine)
	}
}

// sayNextAccess prints the next-step lines that fill a restricted portal's
// access list (L-13), which the admin does on this host once the portal is
// active: the application's own key, a key portalgun makes, or a link.
func (r *runner) sayNextAccess(n registry.Name) {
	if !n.Access.Restricted() {
		return
	}
	r.say("Next: portalgun key add %s", n.Name)
	r.say("Next: portalgun key generate %s", n.Name)
	r.say("Next: portalgun link generate %s", n.Name)
}

// addFixed is what `open --name <label>.<wildcard label>` does with its
// values, for a portal under a wildcard: the wildcard decides the machine. The portal
// is active at once if its wildcard is, and pending with it if not.
func (r *runner) addFixed(name string, o registry.NameOptions) int {
	if err := r.reg.AddFixedWith(name, o, r.now()); err != nil {
		return r.regErr(err)
	}
	n, err := r.reg.GetName(name)
	if err != nil {
		return r.regErr(err)
	}
	w, err := r.reg.WildcardFor(name)
	if err != nil {
		return r.regErr(err)
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	r.logAction("open " + n.Name + " on " + b.Name)
	if n.Unlisted {
		// On a line of its own, to copy.
		r.say("%s", n.Name)
	}
	if n.State == registry.StateActive {
		r.say("The portal is active at once: its wildcard %s is active, and a portal under it needs no DNS records.", w.Name)
	} else {
		r.say("The portal is pending with its wildcard %s: it needs no DNS records, and is active when `portalgun verify` activates the wildcard.", w.Name)
	}
	r.accessNote(n)
	if n.State == registry.StateActive {
		code := r.signAndPush(b.Red)
		if code != exitFail {
			r.sayNextAccess(n)
		}
		return code
	}
	r.say("Next: portalgun verify '%s'", w.Name)
	r.sayNextAccess(n)
	return exitOK
}

// addUnlisted is `open` with no --name: the admin makes the label itself,
// names.UnlistedNameLen random characters, and registers a fixed name under the
// machine's wildcard, marked unlisted (K-54, K-55). The full name is printed
// on a line of its own.
func (r *runner) addUnlisted(blueName string, o registry.NameOptions) int {
	if _, err := r.reg.GetBlue(blueName); err != nil {
		return r.regErr(err)
	}
	w, err := r.reg.GetWildcard(blueName)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		return r.fail(msgUnlistedNoWildcard)
	case err != nil:
		return r.regErr(err)
	}
	src := r.random()
	rest := strings.TrimPrefix(w.Name, "*.")
	name := ""
	for tries := 0; tries < 8 && name == ""; tries++ {
		l, err := names.RandomLabel(src, names.UnlistedNameLen)
		if err != nil {
			return r.fail(msgNoRandomName)
		}
		if _, err := r.reg.GetName(l + "." + rest); errors.Is(err, registry.ErrNotFound) {
			name = l + "." + rest
		} else if err != nil {
			return r.regErr(err)
		}
	}
	if name == "" {
		return r.fail(msgNoRandomName)
	}
	o.Unlisted = true
	return r.addFixed(name, o)
}

// cmdVerify is `verify`: the argument names a portal by any of the forms
// of resolvePortal (L-8, N-34).
func cmdVerify(r *runner, arg string) int {
	n, code, ok := r.portalNamed(arg, true)
	if !ok {
		return code
	}
	if n.State == registry.StateActive {
		r.say("portal %s is already active", n.Name)
		return exitOK
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	red, err := r.reg.GetRed(b.Red)
	if err != nil {
		return r.regErr(err)
	}
	switch n.Kind {
	case registry.KindFixed:
		return r.fail(msgUnderWildcard)
	}
	check := r.checkStatic
	if n.Kind == registry.KindWildcard || n.Kind == registry.KindWildPortal {
		check = r.checkWildcard
	}
	if why := check(n, b, red); why != "" {
		r.unvouchedSaid = r.unvouchedSaid || why == msgUnvouched
		r.fail("portal " + n.Name + " stays pending: " + why)
		r.warn("portalgun: " + msgEarlyAnswer)
		return exitFail
	}
	if err := r.reg.ActivateName(n.Name, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("verify " + n.Name)
	r.say("portal %s is active", n.Name)
	if n.Kind == registry.KindWildcard {
		under, err := r.under(n)
		if err != nil {
			return r.regErr(err)
		}
		r.say("%d portals under it are active with it", len(under))
	}
	return r.signAndPush(red.Name)
}

// cmdClose is `close`: the argument is the portal's full name, a port or the
// end of a socket's path, never the start of a name.
func cmdClose(r *runner, arg string) int {
	n, code, ok := r.portalNamed(arg, false)
	if !ok {
		return code
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	under, err := r.under(n)
	if err != nil {
		return r.regErr(err)
	}
	if err := r.reg.RemoveName(n.Name, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("close " + n.Name)
	if n.State != registry.StateActive {
		r.say("portal %s was pending and is gone", n.Name)
		if n.Kind == registry.KindWildcard {
			r.say("%d portals under it are gone with it", len(under))
		}
		return exitOK
	}
	r.say("portal %s closed", n.Name)
	switch n.Kind {
	case registry.KindWildcard, registry.KindWildPortal:
		if n.Kind == registry.KindWildcard {
			r.say("%d portals under it are gone with it", len(under))
		}
		for _, line := range wildcardRecords(n, b) {
			r.say("remove this record from DNS: %s", line)
		}
		r.say("%s", msgBackup)
	case registry.KindStatic:
		r.say("remove this record from DNS: %s", caaLine(n.Name, b.Pair))
		r.say("%s", msgBackup)
	}
	return r.signAndPush(b.Red)
}

// parseRevoke reads `revoke <portal> --keys | --links | --all`: exactly one
// of the three.
func parseRevoke(rest []string) parsed {
	fs := newFlagSet("revoke")
	keys := fs.Bool("keys", false, "")
	links := fs.Bool("links", false, "")
	all := fs.Bool("all", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	if btoi(*keys)+btoi(*links)+btoi(*all) != 1 {
		return usageErr(msgRevokeOne)
	}
	name := pos[0]
	doKeys, doLinks := *keys || *all, *links || *all
	return parsed{act: func(r *runner) int { return r.cmdRevoke(name, doKeys, doLinks) }}
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// cmdRevoke ends every key of a portal, every link of it with their
// sessions, or both, by removing them from the registry (SPEC §6, "Proposed
// for phase N"); then it pushes once. With --all, a portal that has only one
// of the two ends that one; one that has neither is refused.
func (r *runner) cmdRevoke(arg string, keys, links bool) int {
	n, code, ok := r.portalNamed(arg, true)
	if !ok {
		return code
	}
	count := func(k credKind) (int, error) {
		if !n.Access.Restricted() || n.Kind == registry.KindWildcard {
			return 0, nil
		}
		cs, err := r.reg.PortalCredentials(n.Name, k.kind)
		return len(cs), err
	}
	nk, err := count(keyKind)
	if err != nil {
		return r.regErr(err)
	}
	nl, err := count(linkKind)
	if err != nil {
		return r.regErr(err)
	}
	both := keys && links
	if keys && nk == 0 && !both {
		return r.fail(msgNoKeys)
	}
	if links && nl == 0 && !both {
		return r.fail(msgNoLinks)
	}
	keys, links = keys && nk > 0, links && nl > 0
	if !keys && !links {
		return r.fail(msgNothingToRevoke)
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	for _, k := range []credKind{keyKind, linkKind} {
		if k.kind == registry.CredentialKey && !keys || k.kind == registry.CredentialLink && !links {
			continue
		}
		if _, err := r.reg.RemoveCredentials(n.Name, k.kind, nil); err != nil {
			return r.regErr(err)
		}
		r.logAction("revoke " + n.Name + " --" + k.word + "s")
		r.say(k.all, n.Name)
	}
	return r.signAndPush(b.Red)
}

// cmdList is `list`: one line for each portal, with how many keys and links
// of each the registry holds.
func cmdList(r *runner) int {
	all, err := r.reg.ListNames("")
	if err != nil {
		return r.regErr(err)
	}
	blues, err := r.reg.ListBlues("")
	if err != nil {
		return r.regErr(err)
	}
	type counts struct{ keys, links int }
	by := map[string]*counts{}
	for _, b := range blues {
		creds, err := r.reg.Credentials(b.Name)
		if err != nil {
			return r.regErr(err)
		}
		for _, c := range creds {
			n := by[c.Name]
			if n == nil {
				n = &counts{}
				by[c.Name] = n
			}
			if c.Kind == registry.CredentialKey {
				n.keys++
			} else {
				n.links++
			}
		}
	}
	for _, n := range all {
		c := by[n.Name]
		if c == nil {
			c = &counts{}
		}
		r.say("%s", listLine(n, c.keys, c.links))
	}
	return exitOK
}

func (r *runner) warn(text string) { r.env.Stderr.Write([]byte(text + "\n")) }
