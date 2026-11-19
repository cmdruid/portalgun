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
	// msgMachineOutlives is what machine rm says outlives the machine
	// (SPEC §8, "A compromised machine").
	msgMachineOutlives = "the machine's certificates already issued stay valid until they expire, up to 90 days, and nothing revokes them; " +
		"its keys must never be used again; the names it held are held back, and no other machine may be given them"
)

// regErr prints the fixed line for a registry error and returns the exit
// status. The registry's errors hold no input; the two whose wrapped text
// names the rule broken are printed with it.
func (r *runner) regErr(err error) int {
	switch {
	case errors.Is(err, registry.ErrNotFound):
		return r.fail("refused: no such gateway, machine or portal is registered")
	case errors.Is(err, registry.ErrInvalid):
		return r.fail("refused: " + err.Error())
	case errors.Is(err, registry.ErrExists):
		return r.fail("refused: " + err.Error())
	case errors.Is(err, registry.ErrInUse):
		return r.fail("refused: the gateway still has machines")
	case errors.Is(err, registry.ErrHeldBack):
		return r.fail("refused: this name was held by another machine and is held back")
	case errors.Is(err, registry.ErrClockBehind):
		return r.fail("the clock is earlier than the newest signing time on record; `portalgun push --reset-clock` resets it")
	case errors.Is(err, registry.ErrSignerChanged):
		return r.fail("the signing key is not the one the registry records")
	case errors.Is(err, registry.ErrSchema):
		return r.fail(msgOtherVersion)
	case errors.Is(err, registry.ErrSocketsOnly):
		return r.fail(msgSocketsOnly)
	}
	return r.fail("the registry failed (storage)")
}

// msgSocketsOnly is the refusal of a portal that leads to a port on a
// machine set up without --allow-ports (SPEC §6, "Proposed for phase P",
// D-6).
const msgSocketsOnly = "refused: this machine takes sockets only; it was set up without --allow-ports"

// msgOtherVersion is the one refusal of a registry file of another version
// of portalgun, or of a file that is not a registry.
const msgOtherVersion = "refused: the registry is of another version of portalgun; nothing was changed"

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

// ---- gateway ----

func parseGatewayAdd(rest []string) parsed {
	fs := newFlagSet("gateway add")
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
				return r.fail("refused: the gateway's name or its zone is not valid")
			}
			signer, err := r.loadSigner()
			if err != nil {
				return r.fail(err.Error())
			}
			r.say("To prepare the public host by hand, run this on it:")
			r.say("portal-red init --zone %s --admin-key %s", zn.String(), signer.Public().String())
			r.say("Then run the same `portalgun gateway add` again with --prepared <tunnel key>, the key that command prints.")
			return exitOK
		}}
	}
	return parsed{act: func(r *runner) int {
		zn, err := names.Parse(z)
		if !names.ValidLabel(name) || err != nil || len(zn.Labels()) < 2 {
			return r.fail("refused: the gateway's name or its zone is not valid")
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
		r.logAction("gateway add " + red.Name)
		code := r.signAndPush(red.Name)
		if code == exitOK {
			r.sayGatewayNext(red.Name)
		}
		return code
	}}
}

// sayGatewayNext closes `gateway add` with what the operator does next
// (L-13): the invite, the private machine's setup, and `machine add`.
func (r *runner) sayGatewayNext(gateway string) {
	r.say("The invite is shown by `portalgun gateway show %s`.", gateway)
	r.say("On the private machine, `portal-blue setup <invite> --agree-tos` prints a pairing string.")
	r.say("Next: portalgun machine add <machine> --gateway %s, with the pairing string on standard input", gateway)
}

func parseGatewayUpgrade(rest []string) parsed {
	fs := newFlagSet("gateway upgrade")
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
				return r.fail("refused: the gateway's name is not valid")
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

func parseGatewayShow(rest []string) parsed {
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

func cmdGatewayList(r *runner) int {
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

func cmdGatewayRm(r *runner, arg string) int {
	red, err := r.reg.GetRed(arg)
	if err != nil {
		return r.regErr(err)
	}
	if err := r.reg.RemoveRed(red.Name); err != nil {
		return r.regErr(err)
	}
	r.logAction("gateway rm " + red.Name)
	r.say("gateway %s removed", red.Name)
	return exitOK
}

// ---- machine ----

func parseMachineAdd(rest []string) parsed {
	fs := newFlagSet("machine add")
	redName := fs.String("gateway", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 || *redName == "" {
		return usageErr("")
	}
	name, red := pos[0], *redName
	return parsed{act: func(r *runner) int {
		text, why := r.readPasted(pastedPair)
		if why != "" {
			return r.fail(why)
		}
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
			return r.fail("refused: a machine of that name exists; re-pairing comes in a later version")
		}
		if err := r.reg.AddBlueAt(name, red, *pair, r.now()); err != nil {
			return r.regErr(err)
		}
		b, err := r.reg.GetBlue(name)
		if err != nil {
			return r.regErr(err)
		}
		r.logAction("machine add " + b.Name + " gateway " + b.Red)
		r.say("machine %s added to gateway %s: %s", b.Name, b.Red, choicesOf(b))
		return r.signAndPush(b.Red)
	}}
}

// The words of a machine's two choices at set-up (SPEC §6, "Proposed for
// phase P", D-1, D-2): what its portals may lead to, and whether its host
// was allowed not to confine the network.
const (
	wordSocketsOnly = "sockets-only"
	wordPorts       = "ports"
	wordUnconfined  = "unconfined"
)

// choiceWords are the words `machine list` prints for b's choices: ports or
// sockets-only, then unconfined when b was set up with --allow-unconfined.
// It is pure.
func choiceWords(b registry.Blue) []string {
	out := []string{wordSocketsOnly}
	if b.Pair.AllowPorts {
		out[0] = wordPorts
	}
	if !b.Pair.HostConfines {
		out = append(out, wordUnconfined)
	}
	return out
}

// choicesOf says b's two choices in words: what its portals may lead to,
// and where it runs. It is pure.
func choicesOf(b registry.Blue) string {
	s := "its portals lead to sockets only (set up without --allow-ports)"
	if b.Pair.AllowPorts {
		s = "its portals may lead to ports (set up with --allow-ports)"
	}
	if b.Pair.HostConfines {
		return s + "; it was set up to run only where its unit confines the network (set up without --allow-unconfined), which this version of portal-blue does not test"
	}
	return s + "; it runs where its unit does not confine the network (set up with --allow-unconfined)"
}

func cmdMachineRm(r *runner, arg string) int {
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
	r.logAction("machine rm " + b.Name)
	r.say("machine %s removed", b.Name)
	for _, n := range active {
		switch n.Kind {
		case registry.KindStatic:
			r.say("remove this record from DNS: %s", caaLine(n.Name, b.Pair))
		case registry.KindWildcard, registry.KindWildPortal:
			for _, line := range wildcardRecords(n, b) {
				r.say("remove this record from DNS: %s", line)
			}
		}
	}
	r.say("%s", msgBackup)
	r.warn(msgMachineOutlives)
	return r.signAndPush(b.Red)
}

func cmdMachineList(r *runner) int {
	blues, err := r.reg.ListBlues("")
	if err != nil {
		return r.regErr(err)
	}
	for _, b := range blues {
		line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s", b.Name, b.Red, b.Pair.PortalKey, b.Pair.Authority, b.Pair.Account,
			strings.Join(choiceWords(b), "\t"))
		if b.OwnAuthority() {
			line += fmt.Sprintf("\twildcard %s %s", b.WildcardAuthority, b.WildcardAccount)
		}
		r.say("%s", line)
	}
	return exitOK
}

// parseIssuerAccount reads `machine issuer-account <machine>`, with the line
// `portal-blue wildcard-issuer` printed on standard input (D-2a).
func parseIssuerAccount(rest []string) parsed {
	pos, ok := parseMixed(newFlagSet("machine issuer-account"), rest)
	if !ok || len(pos) != 1 {
		return usageErr("")
	}
	name := pos[0]
	return parsed{act: func(r *runner) int {
		text, why := r.readPasted(pastedAccount)
		if why != "" {
			return r.fail(why)
		}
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
			return r.fail("refused: the account line is from another machine: its machine key is not this machine's")
		}
		if err := r.reg.SetWildcardAccount(b.Name, w.Authority, w.Account); err != nil {
			return r.regErr(err)
		}
		r.logAction("machine issuer-account " + b.Name)
		r.say("machine %s: the wildcard is issued by %s under the issuer account %s", b.Name, w.Authority, w.Account)
		r.say("The wildcard's CAA record names this account. Under it only unlisted portals are allowed (`portalgun open %s <destination>` with no --name); named portals keep the machine's first account.", b.Name)
		r.say("A wildcard portal of the machine (`portalgun open %s <destination> --open --wildcard <label>`) is issued under this account too.", b.Name)
		r.say("Next: portalgun machine wildcard %s --label <label>", b.Name)
		return exitOK
	}}
}

// ---- names ----

func caaLine(name string, p pairing.Pair) string {
	return caaLineFor(name, p, "tls-alpn-01")
}

// caaLineFor is the CAA record that lets the machine's own account, and no
// other, obtain a certificate for name by the one challenge method given: a
// static name's is tls-alpn-01 and a wildcard's is dns-01.
func caaLineFor(name string, p pairing.Pair, method string) string {
	return fmt.Sprintf("%s. CAA 0 issue \"%s; accounturi=%s; validationmethods=%s\"", name, p.Authority, p.Account, method)
}

// defaultMaxBody is the largest body a route allows when --max-body is not
// given: one MiB.
const defaultMaxBody = 1 << 20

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

// checkAddresses looks up the address records of nm and of the red's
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
// red if red is empty, naming "any". Anything else: nothing is signed
// or sent, and the status is 1.
func (r *runner) takeOver(red string) int {
	if red != "" {
		if _, err := r.reg.GetRed(red); err != nil {
			return r.regErr(err)
		}
	}
	r.say("Taking over makes the public host hold what this registry says, whatever it holds now.")
	r.say("Machines and names removed since a backup of this registry was taken would come back.")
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

// pushAll signs and pushes every red, in ascending order. The status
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
		r.say("no gateways are registered")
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
