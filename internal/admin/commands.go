package admin

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of the name-verification failures (SPEC §9).
const (
	msgNoAddress   = "the name has no address record"
	msgDiffer      = "the name's addresses differ from the tunnel's"
	msgNoCAA       = "the name has no CAA record"
	msgManyCAA     = "the name has more than one CAA record"
	msgWrongCAA    = "the CAA record is not the one that was printed"
	msgAlias       = "the name is an alias, and an alias cannot carry its own CAA record"
	msgLookup      = "a lookup failed"
	msgUnvouched   = "the resolver did not vouch for the answer: is the zone signed, and does this resolver validate?"
	msgTunnelLook  = "the tunnel name's addresses could not be looked up"
	msgEarlyAnswer = "a resolver asked before the records existed may go on answering \"no such name\" for as long as the zone allows, which can be an hour; run the command again later"
	msgBackup      = "a new backup of the admin directory is due"
)

// regErr prints the fixed line for a registry error and returns the exit
// status. The registry's errors hold no input; the two whose wrapped text
// names the rule broken are printed with it.
func (r *runner) regErr(err error) int {
	switch {
	case errors.Is(err, registry.ErrNotFound):
		return r.fail("refused: no such red portal, blue portal or name is registered")
	case errors.Is(err, registry.ErrInvalid):
		return r.fail("refused: " + err.Error())
	case errors.Is(err, registry.ErrExists):
		return r.fail("refused: " + err.Error())
	case errors.Is(err, registry.ErrInUse):
		return r.fail("refused: the red portal still has blue portals")
	case errors.Is(err, registry.ErrHeldBack):
		return r.fail("refused: this name was held by another portal and is held back")
	case errors.Is(err, registry.ErrClockBehind):
		return r.fail("the clock is earlier than the newest signing time on record; `portalgun push --reset-clock` resets it")
	case errors.Is(err, registry.ErrSignerChanged):
		return r.fail("the signing key is not the one the registry records")
	case errors.Is(err, registry.ErrSchema):
		return r.fail("the registry file is not one this program reads")
	}
	return r.fail("the registry failed (storage)")
}

func parseNoArgs(rest []string, fn func(r *runner) int) parsed {
	pos, ok := parseMixed(newFlagSet(""), rest)
	if !ok || len(pos) != 0 {
		return usageErr("")
	}
	return parsed{act: fn}
}

func parseOne(rest []string, fn func(r *runner, arg string) int) parsed {
	pos, ok := parseMixed(newFlagSet(""), rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	arg := pos[0]
	return parsed{act: func(r *runner) int { return fn(r, arg) }}
}

// ---- red ----

func parseRedInit(rest []string) parsed {
	fs := newFlagSet("red init")
	zone := fs.String("zone", "", "")
	prepared := fs.String("prepared", "", "")
	byHand := fs.Bool("by-hand", false, "")
	pushHost := fs.String("push-host", "", "")
	binary := fs.String("binary", "", "")
	sshConfig := fs.String("ssh-config", "", "")
	wait := fs.Duration("wait", DefaultRecordsWait, "")
	show := fs.Bool("show", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 2 || *zone == "" || *wait < 0 {
		return usageErr("")
	}
	hostFlags := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "push-host", "binary", "ssh-config", "wait", "show":
			hostFlags = true
		}
	})
	if (*prepared != "" || *byHand) && hostFlags || *prepared != "" && *byHand {
		return usageErr("")
	}
	name, dest, z, key := pos[0], pos[1], *zone, *prepared
	a := redInitArgs{name: name, login: dest, zone: z, pushHost: *pushHost, binary: *binary, sshConfig: *sshConfig, wait: *wait}
	switch {
	case *show:
		return parsed{local: true, act: func(r *runner) int {
			s, why := checkInitArgs(a, false)
			if why != "" {
				return r.fail(why)
			}
			showSetup(r.env.Stdout, s.zone.String())
			return exitOK
		}}
	case key == "" && !*byHand:
		return parsed{act: func(r *runner) int { return r.redInitHost(a) }}
	}
	if *byHand {
		return parsed{act: func(r *runner) int {
			zn, err := names.Parse(z)
			if !names.ValidLabel(name) || err != nil || len(zn.Labels()) < 2 {
				return r.fail("refused: the red portal's name or its zone is not valid")
			}
			signer, err := r.loadSigner()
			if err != nil {
				return r.fail(err.Error())
			}
			r.say("To prepare the public host by hand, run this on it:")
			r.say("portal-red init --zone %s --admin-key %s", zn.String(), signer.Public().String())
			r.say("Then run the same `portalgun red init` again with --prepared <tunnel key>, the key that command prints.")
			return exitOK
		}}
	}
	return parsed{act: func(r *runner) int {
		zn, err := names.Parse(z)
		if !names.ValidLabel(name) || err != nil || len(zn.Labels()) < 2 {
			return r.fail("refused: the red portal's name or its zone is not valid")
		}
		nsText, ds, why := r.zoneSigned(zn)
		if why != "" {
			return r.fail(why)
		}
		if err := r.reg.AddSignedRed(name, z, dest, key, nsText, ds, r.now()); err != nil {
			return r.regErr(err)
		}
		red, err := r.reg.GetRed(name)
		if err != nil {
			return r.regErr(err)
		}
		r.say("Recorded for the zone %s; `portalgun check` holds the zone to them:", red.Zone)
		for _, n := range red.NameServers {
			r.say("name server: %s", n)
		}
		for _, d := range red.DS {
			r.say("DS record: %s", d)
		}
		r.say("Add these two records to the zone %s:", red.Zone)
		r.say("tunnel.%s. A/AAAA <the public host's address; fill it in yourself>", red.Zone)
		r.say("%s. CAA 0 issue \";\"", red.Zone)
		r.logAction("red init " + red.Name)
		return r.signAndPush(red.Name)
	}}
}

func parseRedUpgrade(rest []string) parsed {
	fs := newFlagSet("red upgrade")
	binary := fs.String("binary", "", "")
	sshConfig := fs.String("ssh-config", "", "")
	show := fs.Bool("show", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 2 || *binary == "" && !*show {
		return usageErr("")
	}
	a := redUpgradeArgs{name: pos[0], login: pos[1], binary: *binary, sshConfig: *sshConfig}
	if *show {
		return parsed{local: true, act: func(r *runner) int {
			if !names.ValidLabel(a.name) {
				return r.fail("refused: the red portal's name is not valid")
			}
			if !validLogin(a.login) {
				return r.fail("refused: the login is not one this program gives to ssh (letters, digits and . _ - @ : only, not beginning with -)")
			}
			showUpgrade(r.env.Stdout)
			return exitOK
		}}
	}
	return parsed{act: func(r *runner) int { return r.redUpgrade(a) }}
}

func parseRedShow(rest []string) parsed {
	return parseOne(rest, func(r *runner, arg string) int {
		red, err := r.reg.GetRed(arg)
		if err != nil {
			return r.regErr(err)
		}
		signer, err := r.loadSigner()
		if err != nil {
			return r.fail(err.Error())
		}
		inv := pairing.Invite{Format: pairing.Format, Tunnel: "tunnel." + red.Zone, AdminKey: signer.Public().String()}
		text, err := inv.Encode()
		if err != nil {
			return r.fail("the invite cannot be written")
		}
		r.say("%s", text)
		return exitOK
	})
}

func cmdRedList(r *runner) int {
	reds, err := r.reg.ListReds()
	if err != nil {
		return r.regErr(err)
	}
	for _, red := range reds {
		p, err := r.reg.GetPush(red.Name)
		if err != nil {
			return r.regErr(err)
		}
		state := "current"
		if red.Pending {
			state = "pending"
		}
		r.say("%s\t%s\t%s\t%s\t%s", red.Name, red.Zone, red.Destination, state, describe(p))
	}
	return exitOK
}

func cmdRedRm(r *runner, arg string) int {
	red, err := r.reg.GetRed(arg)
	if err != nil {
		return r.regErr(err)
	}
	if err := r.reg.RemoveRed(red.Name); err != nil {
		return r.regErr(err)
	}
	r.logAction("red rm " + red.Name)
	r.say("red %s removed", red.Name)
	return exitOK
}

// ---- blue ----

func parseBlueAdd(rest []string) parsed {
	fs := newFlagSet("blue add")
	redName := fs.String("red", "", "")
	pairText := fs.String("pair", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 || *redName == "" || *pairText == "" {
		return usageErr("")
	}
	name, red, text := pos[0], *redName, *pairText
	return parsed{act: func(r *runner) int {
		pair, err := pairing.ParsePair(text)
		switch {
		case errors.Is(err, pairing.ErrFormat):
			return r.fail("refused: the pairing string is in a format this program does not read")
		case errors.Is(err, pairing.ErrInvalid):
			return r.fail("refused: a field of the pairing string breaks its rule")
		case err != nil:
			return r.fail("refused: the pairing string is not in the accepted spelling")
		}
		if _, err := r.reg.GetBlue(name); err == nil {
			return r.fail("refused: a blue portal of that name exists; re-pairing comes in a later version")
		}
		if err := r.reg.AddBlueAt(name, red, *pair, r.now()); err != nil {
			return r.regErr(err)
		}
		b, err := r.reg.GetBlue(name)
		if err != nil {
			return r.regErr(err)
		}
		r.logAction("blue add " + b.Name + " red " + b.Red)
		r.say("blue %s added to red %s", b.Name, b.Red)
		return r.signAndPush(b.Red)
	}}
}

func cmdBlueRm(r *runner, arg string) int {
	b, err := r.reg.GetBlue(arg)
	if err != nil {
		return r.regErr(err)
	}
	active, err := r.reg.ActiveNames(b.Name)
	if err != nil {
		return r.regErr(err)
	}
	if err := r.reg.RemoveBlue(b.Name, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("blue rm " + b.Name)
	r.say("blue %s removed", b.Name)
	for _, n := range active {
		switch n.Kind {
		case registry.KindStatic:
			r.say("remove this record from DNS: %s", caaLine(n.Name, b.Pair))
		case registry.KindWildcard:
			for _, line := range wildcardRecords(n, b) {
				r.say("remove this record from DNS: %s", line)
			}
		}
	}
	r.say("%s", msgBackup)
	return r.signAndPush(b.Red)
}

func cmdBlueList(r *runner) int {
	blues, err := r.reg.ListBlues("")
	if err != nil {
		return r.regErr(err)
	}
	for _, b := range blues {
		line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s", b.Name, b.Red, b.Pair.PortalKey, b.Pair.Authority, b.Pair.Account)
		if b.OwnAuthority() {
			line += fmt.Sprintf("\twildcard %s %s", b.WildcardAuthority, b.WildcardAccount)
		}
		r.say("%s", line)
	}
	return exitOK
}

// parseBlueWildcardAccount reads `blue wildcard-account <blue> --account
// <line>`: the line is the one `portal-blue wildcard-authority` printed.
func parseBlueWildcardAccount(rest []string) parsed {
	fs := newFlagSet("blue wildcard-account")
	line := fs.String("account", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 || *line == "" {
		return usageErr("")
	}
	name, text := pos[0], *line
	return parsed{act: func(r *runner) int {
		w, err := pairing.ParseWildcardAccount(text)
		switch {
		case errors.Is(err, pairing.ErrFormat):
			return r.fail("refused: the account line is in a format this program does not read")
		case errors.Is(err, pairing.ErrInvalid):
			return r.fail("refused: a field of the account line breaks its rule")
		case err != nil:
			return r.fail("refused: the account line is not in the accepted spelling")
		}
		b, err := r.reg.GetBlue(name)
		if err != nil {
			return r.regErr(err)
		}
		if w.PortalKey != b.Pair.PortalKey {
			return r.fail("refused: the account line is from another portal: its portal key is not this portal's")
		}
		if err := r.reg.SetWildcardAccount(b.Name, w.Authority, w.Account); err != nil {
			return r.regErr(err)
		}
		r.logAction("blue wildcard-account " + b.Name)
		r.say("blue %s: the wildcard is issued by %s under the account %s", b.Name, w.Authority, w.Account)
		r.say("Next: add the wildcard with `portalgun name add '*.<label>.<zone>' --blue %s --account <account>:<number>`; its CAA record names this account. Under it only door names are allowed (`name add --door --blue %s ...`); static names keep the portal's first account.", b.Name, b.Name)
		return exitOK
	}}
}

// ---- names ----

func caaLine(name string, p pairing.Pair) string {
	return caaLineFor(name, p, "tls-alpn-01")
}

// caaLineFor is the CAA record that lets the portal's own account, and no
// other, obtain a certificate for name by the one challenge method given: a
// static name's is tls-alpn-01 and a wildcard's is dns-01.
func caaLineFor(name string, p pairing.Pair, method string) string {
	return fmt.Sprintf("%s. CAA 0 issue \"%s; accounturi=%s; validationmethods=%s\"", name, p.Authority, p.Account, method)
}

func parseNameAdd(rest []string) parsed {
	fs := newFlagSet("name add")
	blue := fs.String("blue", "", "")
	mode := fs.String("mode", "", "")
	port := fs.String("port", "", "")
	socket := fs.String("socket", "", "")
	account := fs.String("account", "", "")
	random := fs.String("random", "", "")
	ports := fs.String("ports", "", "")
	route := fs.String("route", "", "")
	methods := fs.String("methods", "", "")
	maxBody := fs.String("max-body", "", "")
	keyTTL := fs.String("key-max-ttl", "", "")
	door := fs.Bool("door", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != btoi(!*door) {
		return usageErr("")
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
	name, blueName := "", *blue
	if !*door {
		name = pos[0]
	}
	keyFlags := *route != "" || *methods != "" || *maxBody != "" || *keyTTL != ""
	if strings.HasPrefix(name, "*.") {
		if *socket != "" || keyFlags {
			return usageErr("a wildcard takes no --mode, no --port and no --socket")
		}
		return parseWildcardAdd(name, blueName, acct, *mode, *port, *random, *ports)
	}
	if *random != "" || *ports != "" {
		return usageErr("--random and --ports are for a wildcard")
	}
	if *door && (blueName == "" || acct != nil) {
		return usageErr("a door is made with --blue and no name and no --account")
	}
	if (*port == "") == (*socket == "") {
		return usageErr("a name leads to exactly one of --port and --socket")
	}
	o := registry.NameOptions{Socket: *socket, Account: acct, Door: *door}
	switch *mode {
	case "open":
		o.Mode = grant.ModeOpen
	case "link":
		o.Mode = grant.ModeLink
	case "key":
		o.Mode = grant.ModeKey
	case "link,key":
		o.Mode = grant.ModeLinkKey
	default:
		return usageErr("--mode is open, link, key or link,key")
	}
	if *port != "" {
		p, err := strconv.Atoi(*port)
		if err != nil {
			return usageErr("the port must be a number")
		}
		o.Port = p
	}
	if keyFlags && !o.Mode.HasKey() {
		return usageErr("--route, --methods, --max-body and --key-max-ttl go with a mode that has key")
	}
	if o.Mode.HasKey() {
		if *route == "" || *methods == "" {
			return usageErr("a mode that has key needs --route <path> and --methods <list>")
		}
		rt := grant.Route{Path: *route, Methods: strings.Split(*methods, ","), MaxBody: defaultMaxBody}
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
	if *door {
		return parsed{act: func(r *runner) int { return r.addDoor(blueName, o) }}
	}
	return parsed{act: func(r *runner) int { return r.nameAdd(name, blueName, o) }}
}

// defaultMaxBody is the largest body a route allows when --max-body is not
// given: one MiB.
const defaultMaxBody = 1 << 20

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// parseLife reads a key's longest life: a Go duration of whole seconds (90m,
// 12h), or whole days (90d). It is positive and not more than grant.MaxKeyTTL
// seconds. It returns the seconds.
func parseLife(s string) (int64, error) {
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseInt(days, 10, 64)
		if err != nil || n < 1 || n > grant.MaxKeyTTL/86400 {
			return 0, errors.New("bad")
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, err
		}
	}
	if d < time.Second || d%time.Second != 0 || int64(d/time.Second) > grant.MaxKeyTTL {
		return 0, errors.New("bad")
	}
	return int64(d / time.Second), nil
}

// nameAdd is `name add` for a name that is not a wildcard. A name that stands
// under a registered wildcard is a fixed name: the wildcard decides its
// portal and its account, so none is given. Any other name is a static name
// and needs its portal.
func (r *runner) nameAdd(name, blueName string, o registry.NameOptions) int {
	_, err := r.reg.WildcardFor(name)
	switch {
	case err == nil:
		if blueName != "" || o.Account != nil {
			return r.fail(msgFixedGiven)
		}
		return r.addFixed(name, o, "")
	case !errors.Is(err, registry.ErrNotFound):
		return r.regErr(err)
	case blueName == "":
		return r.fail(msgNoBlue)
	}
	return r.addName(name, blueName, o, "")
}

// addName is what `name add` does with its values, and what `request approve`
// does with a request's: it registers the name as pending, records the action
// (with via, if not empty, after it) and prints the DNS records and the
// warning or the link-name line.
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
	r.logAction("name add " + n.Name + " blue " + b.Name + via)
	r.say("Add these two records:")
	r.say("%s. A/AAAA <the same address records as tunnel.%s.>", n.Name, red.Zone)
	r.say("%s", caaLine(n.Name, b.Pair))
	r.say("The name is pending until `portalgun name verify` finds them.")
	r.modeNote(n, n.Account)
	return exitOK
}

func sameAddrs(a, b []netip.Addr) bool {
	norm := func(in []netip.Addr) []netip.Addr {
		out := slices.Clone(in)
		slices.SortFunc(out, netip.Addr.Compare)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

// checkStatic looks up a static name's records and returns the fixed text of
// the first check that fails, or "" if every check passes.
func (r *runner) checkStatic(n registry.Name, b registry.Blue, red registry.Red) string {
	nm, err := names.Parse(n.Name)
	if err != nil {
		return msgLookup
	}
	if why := r.checkAddresses(nm, red, msgNoAddress, msgDiffer); why != "" {
		return why
	}
	return r.checkCAA(nm, b.Pair, "tls-alpn-01")
}

// checkAddresses looks up the address records of nm and of the red portal's
// tunnel name and returns the fixed text of the first check that fails, or
// "" if nm has some and they are the tunnel's.
func (r *runner) checkAddresses(nm names.Name, red registry.Red, none, differ string) string {
	tn, err := names.Parse("tunnel." + red.Zone)
	if err != nil {
		return msgLookup
	}
	addrs, err := r.env.Resolver.Addresses(r.ctx, nm)
	switch {
	case errors.Is(err, ErrNotValidated):
		return msgUnvouched
	case errors.Is(err, ErrAlias):
		return msgAlias
	case errors.Is(err, ErrNoSuchName):
		return none
	case err != nil:
		return msgLookup
	case len(addrs) == 0:
		return none
	}
	taddrs, err := r.env.Resolver.Addresses(r.ctx, tn)
	switch {
	case errors.Is(err, ErrNotValidated):
		return msgUnvouched
	case err != nil:
		return msgTunnelLook
	}
	if !sameAddrs(addrs, taddrs) {
		return differ
	}
	return ""
}

// checkCAA looks up the CAA records of nm and returns the fixed text of the
// first check that fails, or "" if there is exactly one and it is the record
// that lets the account of pair p obtain a certificate by method alone.
func (r *runner) checkCAA(nm names.Name, p pairing.Pair, method string) string {
	recs, err := r.env.Resolver.CAA(r.ctx, nm)
	switch {
	case errors.Is(err, ErrNotValidated):
		return msgUnvouched
	case errors.Is(err, ErrAlias):
		return msgAlias
	case errors.Is(err, ErrNoSuchName):
		return msgNoCAA
	case err != nil:
		return msgLookup
	case len(recs) == 0:
		return msgNoCAA
	case len(recs) > 1:
		return msgManyCAA
	case !caaMatchesMethod(recs[0], p.Authority, p.Account, method):
		return msgWrongCAA
	}
	return ""
}

func cmdNameVerify(r *runner, arg string) int {
	n, err := r.reg.GetName(arg)
	if err != nil {
		return r.regErr(err)
	}
	if n.State == registry.StateActive {
		r.say("name %s is already active", n.Name)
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
		r.fail("name " + n.Name + " stays pending: " + why)
		fmt.Fprintln(r.env.Stderr, "portalgun: "+msgEarlyAnswer)
		return exitFail
	}
	if err := r.reg.ActivateName(n.Name, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("name verify " + n.Name)
	r.say("name %s is active", n.Name)
	if n.Kind == registry.KindWildcard {
		under, err := r.under(n)
		if err != nil {
			return r.regErr(err)
		}
		r.say("%d names under it are active with it", len(under))
	}
	return r.signAndPush(red.Name)
}

func cmdNameRm(r *runner, arg string) int {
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
	r.logAction("name rm " + n.Name)
	if n.State != registry.StateActive {
		r.say("name %s was pending and is gone", n.Name)
		if n.Kind == registry.KindWildcard {
			r.say("%d names under it are gone with it", len(under))
		}
		return exitOK
	}
	r.say("name %s removed", n.Name)
	switch n.Kind {
	case registry.KindWildcard:
		r.say("%d names under it are gone with it", len(under))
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

// parseLinkRevoke reads `link revoke --all <name>`. The admin cannot end a
// single link; that is done on the private machine.
func parseLinkRevoke(rest []string) parsed {
	fs := newFlagSet("link revoke")
	all := fs.Bool("all", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || !*all || len(pos) != 1 {
		return usageErr("")
	}
	name := pos[0]
	return parsed{act: func(r *runner) int { return cmdLinkRevokeAll(r, name) }}
}

// parseKeyRevoke reads `key revoke --all <name>`.
func parseKeyRevoke(rest []string) parsed {
	fs := newFlagSet("key revoke")
	all := fs.Bool("all", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || !*all || len(pos) != 1 {
		return usageErr("")
	}
	name := pos[0]
	return parsed{act: func(r *runner) int { return cmdKeyRevokeAll(r, name) }}
}

// cmdLinkRevokeAll ends every link and session of a name whose mode has link
// by raising its link generation (SPEC §6 "Making a link"), then pushes as
// `name rm` does. Its keys are not touched.
func cmdLinkRevokeAll(r *runner, arg string) int {
	n, err := r.reg.GetName(arg)
	if err != nil {
		return r.regErr(err)
	}
	if !n.Mode.HasLink() {
		return r.fail("refused: this name has no links to end")
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	if _, err := r.reg.RaiseGeneration(n.Name, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("link revoke --all " + n.Name)
	r.say("every link and session of %s ends when the portal receives the grant", n.Name)
	return r.signAndPush(b.Red)
}

// cmdKeyRevokeAll ends every key of a name whose mode has key by raising its
// key generation (K-22), then pushes as `link revoke --all` does. Its links
// are not touched.
func cmdKeyRevokeAll(r *runner, arg string) int {
	n, err := r.reg.GetName(arg)
	if err != nil {
		return r.regErr(err)
	}
	if !n.Mode.HasKey() {
		return r.fail("refused: this name has no keys to end")
	}
	b, err := r.reg.GetBlue(n.Blue)
	if err != nil {
		return r.regErr(err)
	}
	if _, err := r.reg.RaiseKeyGeneration(n.Name, r.now()); err != nil {
		return r.regErr(err)
	}
	r.logAction("key revoke --all " + n.Name)
	r.say("every key of %s ends when the portal receives the grant", n.Name)
	return r.signAndPush(b.Red)
}

func cmdNameList(r *runner) int {
	all, err := r.reg.ListNames("")
	if err != nil {
		return r.regErr(err)
	}
	// A fixed or a random name is its wildcard's account's, and a random
	// name leads into its wildcard's port block.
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

// ---- push ----

func parsePush(rest []string) parsed {
	fs := newFlagSet("push")
	reset := fs.Bool("reset-clock", false, "")
	takeOver := fs.Bool("take-over", false, "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) > 1 || (*reset && len(pos) > 0) || (*reset && *takeOver) {
		return usageErr("")
	}
	if *reset {
		return parsed{act: cmdResetClock}
	}
	if *takeOver {
		red := ""
		if len(pos) == 1 {
			red = pos[0]
		}
		return parsed{act: func(r *runner) int { return r.takeOver(red) }}
	}
	if len(pos) == 1 {
		red := pos[0]
		return parsed{act: func(r *runner) int { return r.signAndPush(red) }}
	}
	return parsed{act: func(r *runner) int { return r.pushAll() }}
}

// takeOver is `push --take-over [<red>]` (SPEC §10, "a push says what it
// replaces"): it says what taking over means, and only when the words
// "take over" are typed on standard input does it push to red, or to every
// red portal if red is empty, naming "any". Anything else: nothing is signed
// or sent, and the status is 1.
func (r *runner) takeOver(red string) int {
	if red != "" {
		if _, err := r.reg.GetRed(red); err != nil {
			return r.regErr(err)
		}
	}
	r.say("Taking over makes the public host hold what this registry says, whatever it holds now.")
	r.say("Portals and names removed since a backup of this registry was taken would come back.")
	r.say("`portalgun reconcile`, which will compare the two, does not exist yet. Type the words take over to go on:")
	line, _ := bufio.NewReader(io.LimitReader(r.env.Stdin, 256)).ReadString('\n')
	if strings.TrimSuffix(line, "\n") != "take over" {
		return r.fail("not confirmed; nothing was signed or sent")
	}
	if red != "" {
		r.logAction("push --take-over " + red)
		return r.signAndPushNaming(red, true)
	}
	r.logAction("push --take-over")
	return r.pushEach(func(name string) int { return r.signAndPushNaming(name, true) })
}

// pushAll signs and pushes every red portal, in ascending order. The status
// is 1 if any failed before a push, else 3 if any is not accepted, else 0.
func (r *runner) pushAll() int {
	return r.pushEach(r.signAndPush)
}

// pushEach is pushAll with each in place of signAndPush.
func (r *runner) pushEach(each func(red string) int) int {
	reds, err := r.reg.ListReds()
	if err != nil {
		return r.regErr(err)
	}
	if len(reds) == 0 {
		r.say("no red portals are registered")
		return exitOK
	}
	code := exitOK
	for _, red := range reds {
		switch c := each(red.Name); {
		case c == exitFail:
			code = exitFail
		case c == exitPending && code != exitFail:
			code = exitPending
		}
	}
	return code
}

func cmdResetClock(r *runner) int {
	sg, err := r.reg.GetSigning()
	if err != nil {
		return r.regErr(err)
	}
	now := r.now()
	newest := "none"
	if sg.Newest > 0 {
		newest = rfc3339(sg.Newest)
	}
	r.say("newest signing time on record: %s", newest)
	r.say("the clock's time:               %s", rfc3339(now))
	r.say("Resetting sets the signing time and the serial number to the clock's time. Type the word reset to go on:")
	line, _ := bufio.NewReader(io.LimitReader(r.env.Stdin, 256)).ReadString('\n')
	if strings.TrimSuffix(line, "\n") != "reset" {
		return r.fail("not confirmed; nothing was changed")
	}
	if err := r.reg.ResetClock(now); err != nil {
		return r.regErr(err)
	}
	r.logAction("push --reset-clock")
	r.say("the signing time and the serial number are reset")
	return r.pushAll()
}
