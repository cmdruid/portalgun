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
	msgNeedAccess      = "one of --key, --link and --public is required"
	msgPublicAlone     = "--public goes alone"
	msgKeyOnce         = "--key is given once"
	msgBadKey          = "--key is <METHOD>[,<METHOD>...]:<path>, with both the methods and the path"
	msgKeyFlags        = "--max-body goes with --key"
	msgPublicNeedsName = "--public needs --name: an unlisted name is not a credential"
	msgNameShape       = "--name is one label, or two labels for a portal under the machine's wildcard, and never holds the zone"
	msgNoMatch         = "refused: no portal matches"
	msgManyMatch       = "refused: more than one portal matches; give more of the name"
	msgWildcardMachine = "refused: a portal under a wildcard is opened on the wildcard's machine, and the machine given is another"
	msgRevokeOne       = "revoke takes exactly one of --keys, --links and --all"
	msgNothingToRevoke = "refused: this portal has no keys or links to end"
	// What `open` and `status` say of a port and of a socket (SPEC §6,
	// "Proposed for phase N").
	msgPortLine   = "Any local account on that machine can reach this port directly, without the key or link, and can take the port while the service is down; deploy/README.md shows how to give a TCP-only service a socket."
	msgSocketLine = "portal-blue on that machine must reach this socket: give it access to that socket and to nothing else (deploy/README.md has the recipes). `portalgun status` shows why a socket is not served."
)

// hasLink and hasKey are the ways in to the portal n, read from its access
// and route, until the commands speak of open and restricted portals and
// keys are bearer tokens (SPEC §6, "Proposed for phase O"; step O3): every
// restricted portal takes links (O-9), and a restricted portal with a route
// takes keys in the path, as blue reads it until step O2.
func hasLink(n registry.Name) bool { return n.Access.Restricted() }
func hasKey(n registry.Name) bool  { return n.Access.Restricted() && n.Route != nil }

// accessWord is the word every listing prints for a portal's access, in the
// words of the commands until step O3: public, link, or link+key.
func accessWord(n registry.Name) string {
	switch {
	case !n.Access.Restricted():
		return "public"
	case hasKey(n):
		return "link+key"
	}
	return "link"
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

// parseRoute reads `--key <METHODS>:<path>`: the text before the first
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

// parseOpen reads `open <machine> <socket path | port> (--key <METHODS>:<path>
// | --link | --public | --key <METHODS>:<path> --link) [--name <label>[.<wildcard
// label>]] [--max-body <bytes>]`: it makes a portal. --key makes a
// restricted portal with that route, --link one without, --public an open
// one (step O3 replaces these).
func parseOpen(rest []string) parsed {
	fs := newFlagSet("open")
	var keys listFlag
	fs.Var(&keys, "key", "")
	link := fs.Bool("link", false, "")
	public := fs.Bool("public", false, "")
	name := fs.String("name", "", "")
	maxBody := fs.String("max-body", "", "")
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
	switch {
	case !*public && !*link && len(keys) == 0:
		return usageErr(msgNeedAccess)
	case *public && (*link || len(keys) > 0):
		return usageErr(msgPublicAlone)
	case len(keys) > 1:
		return usageErr(msgKeyOnce)
	case *public && !given["name"]:
		return usageErr(msgPublicNeedsName)
	}
	access := grant.AccessRestricted
	if *public {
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
	if len(keys) == 0 && given["max-body"] {
		return usageErr(msgKeyFlags)
	}
	if len(keys) == 1 {
		methods, path, okRoute := parseRoute(keys[0])
		if !okRoute {
			return usageErr(msgBadKey)
		}
		rt := grant.Route{Path: path, Methods: methods, MaxBody: defaultMaxBody}
		if *maxBody != "" {
			n, err := strconv.ParseInt(*maxBody, 10, 64)
			if err != nil {
				return usageErr("--max-body is a number of bytes")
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

// accessNote says what the access of a portal means for the service behind
// it, and how its keys and links are made: on this host, by the admin (SPEC
// §6, "Proposed for phase N").
func (r *runner) accessNote(n registry.Name) {
	if n.Door {
		r.say("An unlisted portal is not secret: anyone who learns its name can reach what it leads to, subject to its access.")
	}
	switch {
	case hasKey(n):
		r.say("Link+key access: once the portal is active, nobody reaches the service without a link or a key, which `portalgun link new %s` and `portalgun key new %s` make on this host.", n.Name, n.Name)
		r.say("The client's address is https://%s/<key>%s. Keep that address out of logs.", n.Name, n.Route.Path)
	case !n.Access.Restricted():
		r.say("Warning: once the portal is active, a service that trusts local callers is exposed to the whole internet.")
	default:
		r.say("Link access: once the portal is active, nobody reaches the service without a link, which `portalgun link new %s` makes on this host.", n.Name)
	}
	switch {
	case n.Dest.Kind == registry.DestSocket:
		r.say("%s", msgSocketLine)
	case n.Access.Restricted():
		r.say("%s", msgPortLine)
	}
}

// sayNextAccess prints the next-step lines that make a portal's keys and
// links (L-13), which the admin makes on this host once the portal is
// active.
func (r *runner) sayNextAccess(n registry.Name) {
	if hasLink(n) {
		r.say("Next: portalgun link new %s", n.Name)
	}
	if hasKey(n) {
		r.say("Next: portalgun key new %s", n.Name)
	}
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
	if n.Door {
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
// names.DoorNameLen random characters, and registers a fixed name under the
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
		l, err := names.RandomLabel(src, names.DoorNameLen)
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
	o.Door = true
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
	if n.Kind == registry.KindWildcard {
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
	case registry.KindWildcard:
		r.say("%d portals under it are gone with it", len(under))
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
		if !k.has(n) || n.Kind == registry.KindWildcard {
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
