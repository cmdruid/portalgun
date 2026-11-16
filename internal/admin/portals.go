package admin

import (
	"crypto/rand"
	"errors"
	"flag"
	"slices"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of the portal commands (SPEC §9, "Proposed for phase L").
// None repeats what the operator typed.
const (
	msgNeedOn          = "--on <machine> is required"
	msgBadTo           = "--to is port:<n> or socket:<name>"
	msgBadAccess       = "--access is public, link, key or link+key"
	msgBadRoute        = "--route is <METHOD>[,<METHOD>...]:<path>, with both the methods and the path"
	msgRouteNeedsKey   = "--route, --max-body and --key-max-ttl go with an access that has key"
	msgKeyNeedsRoute   = "an access that has key needs --route <METHOD>[,<METHOD>...]:<path>"
	msgUnlistedPublic  = "an unlisted portal cannot have public access: an unlisted name is not a credential"
	msgNameShape       = "--name is one label, or two labels for a portal under the machine's wildcard, and never holds the zone"
	msgNoMatch         = "refused: no portal matches"
	msgManyMatch       = "refused: more than one portal matches; give more of the name"
	msgWildcardMachine = "refused: a portal under a wildcard is opened on the wildcard's machine, and --on names another"
	msgRevokeOne       = "revoke takes exactly one of --keys, --links and --all"
	msgNothingToRevoke = "refused: this portal has no keys or links to end"
)

// accessMode reads an access word as the grant holds it: the words
// `public`, `link`, `key` and `link+key`, and no other.
func accessMode(word string) (grant.Mode, bool) {
	switch word {
	case "public":
		return grant.ModeOpen, true
	case "link":
		return grant.ModeLink, true
	case "key":
		return grant.ModeKey, true
	case "link+key":
		return grant.ModeLinkKey, true
	}
	return "", false
}

// accessWord is the word every listing prints for a grant's mode.
func accessWord(m grant.Mode) string {
	switch m {
	case grant.ModeOpen:
		return "public"
	case grant.ModeLinkKey:
		return "link+key"
	}
	return string(m)
}

// parseTo reads `--to port:<n>` or `--to socket:<name>`: the port, or the
// socket's name. It reports false for anything else. The registry judges the
// values.
func parseTo(to string) (port int, socket string, ok bool) {
	kind, val, found := strings.Cut(to, ":")
	switch {
	case !found || val == "":
		return 0, "", false
	case kind == "port":
		n, err := strconv.Atoi(val)
		return n, "", err == nil
	case kind == "socket":
		return 0, val, true
	}
	return 0, "", false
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

// unlistedRefusal is L-14: an unlisted portal never has public access.
func unlistedRefusal(unlisted bool, m grant.Mode) string {
	if unlisted && m == grant.ModeOpen {
		return msgUnlistedPublic
	}
	return ""
}

// pickPortal chooses the portal a `verify` argument names among all, the
// names the registry holds: the argument as a full name wins; else it must be
// a prefix of exactly one of cands, the names `verify` can act on. It returns
// the name, or the fixed refusal.
func pickPortal(arg string, all, cands []string) (string, string) {
	if slices.Contains(all, arg) {
		return arg, ""
	}
	var found []string
	for _, c := range cands {
		if arg != "" && strings.HasPrefix(c, arg) {
			found = append(found, c)
		}
	}
	switch len(found) {
	case 0:
		return "", msgNoMatch
	case 1:
		return found[0], ""
	}
	return "", msgManyMatch
}

// parseOpen reads `open`: it makes a portal. Behind the parsing it does what
// `open` did with the same values.
func parseOpen(rest []string) parsed {
	fs := newFlagSet("open")
	on := fs.String("on", "", "")
	to := fs.String("to", "", "")
	access := fs.String("access", "", "")
	name := fs.String("name", "", "")
	account := fs.String("account", "", "")
	route := fs.String("route", "", "")
	maxBody := fs.String("max-body", "", "")
	keyTTL := fs.String("key-max-ttl", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 0 {
		return usageErr("")
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if *on == "" {
		return usageErr(msgNeedOn)
	}
	port, socket, okTo := parseTo(*to)
	if !okTo {
		return usageErr(msgBadTo)
	}
	mode, okAccess := accessMode(*access)
	if !okAccess {
		return usageErr(msgBadAccess)
	}
	var acct *grant.Account
	if *account != "" {
		an, num, found := strings.Cut(*account, ":")
		if !found {
			return usageErr("an account is given with its number, which `id` shows on the private machine: <account>:<number>")
		}
		uid, err := strconv.ParseUint(num, 10, 32)
		if err != nil {
			return usageErr("the account's number must be a number")
		}
		acct = &grant.Account{Name: an, UID: uint32(uid)}
	}
	label, wildLabel := "", ""
	unlisted := !given["name"]
	if !unlisted {
		var okName bool
		if label, wildLabel, okName = splitName(*name); !okName {
			return usageErr(msgNameShape)
		}
	}
	if why := unlistedRefusal(unlisted, mode); why != "" {
		return usageErr(why)
	}
	o := registry.NameOptions{Mode: mode, Port: port, Socket: socket, Account: acct}
	keyFlags := given["route"] || given["max-body"] || given["key-max-ttl"]
	if keyFlags && !mode.HasKey() {
		return usageErr(msgRouteNeedsKey)
	}
	if mode.HasKey() {
		if !given["route"] {
			return usageErr(msgKeyNeedsRoute)
		}
		methods, path, okRoute := parseRoute(*route)
		if !okRoute {
			return usageErr(msgBadRoute)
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
		if *keyTTL != "" {
			secs, err := parseLife(*keyTTL)
			if err != nil {
				return usageErr("--key-max-ttl is a duration such as 90m or 12h, or whole days such as 90d")
			}
			o.KeyMaxTTL = secs
		}
	}
	machine := *on
	if unlisted {
		return parsed{act: func(r *runner) int { return r.addUnlisted(machine, o, "") }}
	}
	return parsed{act: func(r *runner) int { return r.openNamed(label, wildLabel, machine, o) }}
}

// openNamed is `open --name`: the name is <label>.<zone>, or
// <label>.<wildcard label>.<zone> under the machine's wildcard, the zone that
// of the machine's gateway. A name under a wildcard is a fixed name: the
// wildcard decides its machine and its account. Any other name is a named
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
		if o.Account != nil {
			return r.fail(msgFixedGiven)
		}
		return r.addFixed(name, o, "")
	case !errors.Is(err, registry.ErrNotFound):
		return r.regErr(err)
	}
	return r.addName(name, machine, o, "")
}

// addName is what `open --name` does with its values, and what `approve`
// does with a request's: it registers the portal as pending, records the
// action (with via, if not empty, after it) and prints the DNS records, the
// warning or the key and link lines, and what is done next.
func (r *runner) addName(name, blueName string, o registry.NameOptions, via string) int {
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
	r.logAction("open " + n.Name + " on " + b.Name + via)
	r.say("Add these two records:")
	r.say("%s. A/AAAA <the same address records as tunnel.%s.>", n.Name, red.Zone)
	r.say("%s", caaLine(n.Name, b.Pair))
	r.say("The portal is pending until `portalgun verify` finds them.")
	r.accessNote(n, n.Account)
	r.say("Next: portalgun verify %s", n.Name)
	return exitOK
}

// accessNote says what the access of a portal means for the service behind
// it; owner is the account that owns the portal, if any.
func (r *runner) accessNote(n registry.Name, owner *grant.Account) {
	// who begins a sentence.
	who := "Root"
	if owner != nil {
		who = "The account " + owner.Name
	}
	if n.Door {
		r.say("An unlisted portal is not secret: anyone who learns its name can reach what it leads to, subject to its access.")
	}
	switch {
	case n.Mode.HasKey():
		route := ""
		if n.Route != nil {
			route = n.Route.Path
		}
		if n.Mode.HasLink() {
			r.say("Link+key access: once the portal is active, nobody reaches the service without a link or a key. %s makes a link with `portal-blue link new` and a key with `portal-blue key new %s` on the private machine.", who, n.Name)
		} else {
			r.say("Key access: once the portal is active, a program reaches the service only with a key. %s makes one with `portal-blue key new %s` on the private machine.", who, n.Name)
		}
		r.say("The client's address is https://%s/<key>%s. Keep that address out of logs.", n.Name, route)
	case n.Mode == grant.ModeOpen:
		r.say("Warning: once the portal is active, a service that trusts local callers is exposed to the whole internet.")
	case owner != nil:
		r.say("Link access: once the portal is active, nobody reaches the service without a link, which the account %s makes on the private machine (`portal-blue link new`).", owner.Name)
	default:
		r.say("Link access with no account: once the portal is active, nobody reaches the service without a link, which only root makes on the private machine (`portal-blue link new`).")
	}
}

// sayNextAccess prints, for an active portal, the next-step lines that make
// its keys and links (L-13). A portal whose note names no account, or root,
// leaves out "as <account>".
func (r *runner) sayNextAccess(n registry.Name, machine string, owner *grant.Account) {
	where := "on " + machine
	if owner != nil && owner.Name != "root" {
		where += " as " + owner.Name
	}
	if n.Mode.HasLink() {
		r.say("Next, %s: portal-blue link new %s", where, n.Name)
	}
	if n.Mode.HasKey() {
		r.say("Next, %s: portal-blue key new %s", where, n.Name)
	}
}

// addFixed is what `open --name <label>.<wildcard label>` does with its
// values, and what `approve` does with a request's, for a portal under a
// wildcard: the wildcard decides the machine, and the account unless the
// portal is unlisted (an unlisted portal has its own, o.Account). The portal
// is active at once if its wildcard is, and pending with it if not. Before
// anything changes, the machine's grant with the portal in it must be in a
// format that the machine and its gateway read (R-2).
func (r *runner) addFixed(name string, o registry.NameOptions, via string) int {
	if w, err := r.reg.WildcardFor(name); err == nil {
		row := registry.Name{Name: name, Blue: w.Blue, Kind: registry.KindFixed, Mode: o.Mode, Door: o.Door, Account: o.Account, RequestID: o.RequestID}
		why, err := r.refuseNewNeed(w.Blue, row)
		if err != nil {
			return r.regErr(err)
		}
		if why != "" {
			return r.fail(why)
		}
	}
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
	r.logAction("open " + n.Name + " on " + b.Name + via)
	if n.Door {
		if n.RequestID != "" {
			// Made by `approve` from an unlisted request (C-6).
			r.say("opened %s", n.Name)
		}
		// On a line of its own, to copy.
		r.say("%s", n.Name)
	}
	if n.State == registry.StateActive {
		r.say("The portal is active at once: its wildcard %s is active, and a portal under it needs no DNS records.", w.Name)
	} else {
		r.say("The portal is pending with its wildcard %s: it needs no DNS records, and is active when `portalgun verify` activates the wildcard.", w.Name)
	}
	owner := w.Account
	if n.Door && n.Account != nil {
		owner = n.Account
	}
	r.accessNote(n, owner)
	if n.State == registry.StateActive {
		code := r.signAndPush(b.Red)
		if code != exitFail {
			r.sayNextAccess(n, b.Name, owner)
		}
		return code
	}
	r.say("Next: portalgun verify '%s'", w.Name)
	return exitOK
}

// addUnlisted is `open` with no --name: the admin makes the label itself,
// names.DoorNameLen random characters, and registers a fixed name under the
// machine's wildcard, marked unlisted (K-54, K-55). The full name is printed
// on a line of its own. The portal is of the account o names, or with none
// named of the wildcard's account; a wildcard with no account leaves no
// account to take (B-6). `approve` makes an unlisted portal from a request
// here too, with the request's account and identifier in o, and via after
// the action it records.
func (r *runner) addUnlisted(blueName string, o registry.NameOptions, via string) int {
	w, err := r.reg.GetWildcard(blueName)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		return r.fail(msgUnlistedNoWildcard)
	case err != nil:
		return r.regErr(err)
	}
	if o.Account == nil {
		if w.Account == nil {
			return r.fail(msgUnlistedNeedsAccount)
		}
		a := *w.Account
		o.Account = &a
	}
	src := r.env.Rand
	if src == nil {
		src = rand.Reader
	}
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
	return r.addFixed(name, o, via)
}

// cmdVerify is `verify`: the argument is a full name, or a prefix of exactly
// one name that verify can act on (L-8).
func cmdVerify(r *runner, arg string) int {
	all, err := r.reg.ListNames("")
	if err != nil {
		return r.regErr(err)
	}
	var allNames, cands []string
	for _, n := range all {
		allNames = append(allNames, n.Name)
		if n.Kind == registry.KindStatic || n.Kind == registry.KindWildcard {
			cands = append(cands, n.Name)
		}
	}
	full, why := pickPortal(arg, allNames, cands)
	if why != "" {
		return r.fail(why)
	}
	n, err := r.reg.GetName(full)
	if err != nil {
		return r.regErr(err)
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
	case registry.KindFixed, registry.KindRandom:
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

// cmdClose is `close`: the argument is the portal's full name, exactly.
func cmdClose(r *runner, arg string) int {
	n, err := r.reg.GetName(arg)
	if err != nil {
		return r.regErr(err)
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

// cmdRevoke ends every key of a portal whose access has key by raising its
// key generation (K-22), and every link and session of one whose access has
// link by raising its link generation (SPEC §6 "Making a link"), keys first;
// then it pushes once. With --all, a portal that has only one of the two ends
// that one; one that has neither (public) is refused.
func (r *runner) cmdRevoke(arg string, keys, links bool) int {
	n, err := r.reg.GetName(arg)
	if err != nil {
		return r.regErr(err)
	}
	both := keys && links
	if keys && !n.Mode.HasKey() && !both {
		return r.fail("refused: this portal has no keys to end")
	}
	if links && !n.Mode.HasLink() && !both {
		return r.fail("refused: this portal has no links to end")
	}
	keys, links = keys && n.Mode.HasKey(), links && n.Mode.HasLink()
	if !keys && !links {
		return r.fail(msgNothingToRevoke)
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	if keys {
		if _, err := r.reg.RaiseKeyGeneration(n.Name, r.now()); err != nil {
			return r.regErr(err)
		}
		r.logAction("revoke " + n.Name + " --keys")
		r.say("every key of %s ends when the machine receives the grant", n.Name)
	}
	if links {
		if _, err := r.reg.RaiseGeneration(n.Name, r.now()); err != nil {
			return r.regErr(err)
		}
		r.logAction("revoke " + n.Name + " --links")
		r.say("every link and session of %s ends when the machine receives the grant", n.Name)
	}
	return r.signAndPush(b.Red)
}

// cmdList is `list`: one line for each portal.
func cmdList(r *runner) int {
	all, err := r.reg.ListNames("")
	if err != nil {
		return r.regErr(err)
	}
	// A fixed name that is not unlisted, and a random name, is its
	// wildcard's account's, and a random name leads into its wildcard's
	// port block.
	wild := map[string]registry.Name{}
	for _, n := range all {
		if n.Kind == registry.KindWildcard {
			wild[n.Blue] = n
		}
	}
	for _, n := range all {
		r.say("%s", listLine(n, wild[n.Blue]))
	}
	return exitOK
}
