package admin

import (
	"crypto/rand"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed texts of the wildcard commands (SPEC §8, names under a wildcard).
const (
	msgNoWildAddress   = "the wildcard has no address record: the probe name under it, probe, answered none"
	msgWildDiffer      = "the wildcard's addresses differ from the tunnel's"
	msgNoDelegation    = "the challenge name has no delegation to the tunnel name; an address record of the wildcard that answers for it is not one"
	msgWrongDelegation = "the challenge name's name servers are not exactly the tunnel name"
	msgUnderWildcard   = "refused: a name under a wildcard is active when its wildcard is; verify the wildcard"
	msgFixedGiven      = "refused: a name under a wildcard takes no --blue and no --account: the wildcard decides both"
	msgNoBlue          = "refused: a static name needs --blue; this name stands under no wildcard that is registered"
	msgNoWildAccount   = "refused: a wildcard needs an account: --account <account>:<number>"
	msgWildcardOther   = "refused: this wildcard is another machine's or has another account"
	msgNoRandomName    = "a random name could not be made"
	msgDoorNoWildcard  = "refused: a door is a name under the machine's wildcard, and this machine has none"
	msgNoAccountSign   = "refused: this name is not open and has no account, so no grant is signed: remove it with `portalgun name rm` and add it again with --account <account>:<number>"
)

// parseWildcardAdd reads `name add '*.<label>.<zone>'`: it takes --blue and
// --account, and with --random <n> also --ports <low>-<high> (given once;
// a wildcard that has its block needs it no more). It takes no --mode and no
// --port. An account is required, but a missing one is a refusal when the
// command runs, not a usage error.
func parseWildcardAdd(name, blue string, acct *grant.Account, mode, port, random, ports string) parsed {
	if blue == "" {
		return usageErr("")
	}
	if mode != "" || port != "" {
		return usageErr("a wildcard takes no --mode and no --port")
	}
	if ports != "" && random == "" {
		return usageErr("--ports goes with --random")
	}
	count, first, last := 0, 0, 0
	if random != "" {
		n, err := strconv.Atoi(random)
		if err != nil || n < 1 {
			return usageErr("--random is a number of random names, at least 1")
		}
		count = n
	}
	if ports != "" {
		lo, hi, ok := strings.Cut(ports, "-")
		f, err1 := strconv.Atoi(lo)
		l, err2 := strconv.Atoi(hi)
		if !ok || err1 != nil || err2 != nil || f == 0 && l == 0 {
			return usageErr("--ports is two port numbers: <low>-<high>")
		}
		first, last = f, l
	}
	return parsed{act: func(r *runner) int { return r.addWildcard(name, blue, acct, count, first, last) }}
}

// randomNames makes count labels of names.RandomNameLen random characters
// under rest ("<label>.<zone>"), none registered and none twice, ascending.
// It makes at most one more than a wildcard may have: the registry refuses
// the number. It reports false if the source of random bytes fails or
// cannot make that many different names.
func (r *runner) randomNames(rest string, count int) ([]string, bool) {
	src := r.env.Rand
	if src == nil {
		src = rand.Reader
	}
	want := min(count, grant.MaxRandomNames+1)
	var out []string
	seen := map[string]bool{}
	for tries := 0; len(out) < want && tries < want*4+16; tries++ {
		l, err := names.RandomLabel(src, names.RandomNameLen)
		if err != nil {
			return nil, false
		}
		full := l + "." + rest
		if seen[full] {
			continue
		}
		if _, err := r.reg.GetName(full); err == nil {
			continue
		} else if !errors.Is(err, registry.ErrNotFound) {
			return nil, false
		}
		seen[full] = true
		out = append(out, full)
	}
	slices.Sort(out)
	return out, len(out) == want
}

// addWildcard is `name add '*.<label>.<zone>'`. A new wildcard is recorded
// pending, with its random names if any, and the three records are printed.
// Run again on a wildcard that exists with --random, it adds random names to
// it and prints them, one a line.
func (r *runner) addWildcard(name, blueName string, acct *grant.Account, count, first, last int) int {
	if acct == nil {
		return r.fail(msgNoWildAccount)
	}
	again := false
	if w, err := r.reg.GetName(name); err == nil && w.Kind == registry.KindWildcard && count > 0 {
		if w.Blue != blueName || w.Account == nil || *w.Account != *acct {
			return r.fail(msgWildcardOther)
		}
		again = true
	}
	var fresh []string
	if count > 0 {
		var ok bool
		if fresh, ok = r.randomNames(strings.TrimPrefix(name, "*."), count); !ok {
			return r.fail(msgNoRandomName)
		}
	}
	if again {
		if err := r.reg.AddRandom(blueName, fresh, first, last, r.now()); err != nil {
			return r.regErr(err)
		}
	} else if err := r.reg.AddWildcard(name, blueName, *acct, fresh, first, last, r.now()); err != nil {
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
	if again {
		r.logAction("name add " + n.Name + " blue " + b.Name + " random " + strconv.Itoa(len(fresh)))
	} else {
		r.logAction("name add " + n.Name + " blue " + b.Name)
		r.say("Add these three records:")
		for _, line := range wildcardRecords(n, b) {
			r.say("%s", line)
		}
		r.say("The wildcard is pending until `portalgun name verify` finds them.")
		r.say("Warning: once the wildcard is active, a service that trusts local callers is exposed to the whole internet through any open name under it.")
	}
	for _, f := range fresh {
		r.say("%s", f)
	}
	if n.State == registry.StateActive {
		return r.signAndPush(red.Name)
	}
	return exitOK
}

// wildcardRecords are the three records of a wildcard "*.<label>.<zone>": its
// address, the delegation of its challenge name to red, and the CAA record at
// its label that allows the wildcard's account (the machine's own unless
// `blue wildcard-account` set another) and the one method.
func wildcardRecords(n registry.Name, b registry.Blue) []string {
	base := strings.TrimPrefix(n.Name, "*.")
	_, zone, _ := strings.Cut(base, ".")
	return []string{
		n.Name + ". A/AAAA <the same address records as tunnel." + zone + ".>",
		"_acme-challenge." + base + ". NS tunnel." + zone + ".",
		caaLineFor(base, b.WildcardPair(), "dns-01"),
	}
}

// addFixed is what `name add <name>.<label>.<zone>` does with its values, and
// what `request approve` does with a request's, for a name under a wildcard:
// the wildcard decides the machine and the account. The name is active at once
// if its wildcard is, and pending with it if not.
func (r *runner) addFixed(name string, o registry.NameOptions, via string) int {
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
	r.logAction("name add " + n.Name + " blue " + b.Name + via)
	if n.Door {
		// On a line of its own, to copy.
		r.say("%s", n.Name)
	}
	if n.State == registry.StateActive {
		r.say("The name is active at once: its wildcard %s is active, and a name under it needs no DNS records.", w.Name)
	} else {
		r.say("The name is pending with its wildcard %s: it needs no DNS records, and is active when `portalgun name verify` activates the wildcard.", w.Name)
	}
	r.modeNote(n, w.Account)
	if n.State == registry.StateActive {
		return r.signAndPush(b.Red)
	}
	return exitOK
}

// addDoor is `name add --door --blue <machine> ...`: the admin makes the
// label itself, names.DoorNameLen random characters, and registers a fixed
// name under the machine's wildcard, marked as a door (K-54, K-55). The full
// name is printed on a line of its own.
func (r *runner) addDoor(blueName string, o registry.NameOptions) int {
	w, err := r.reg.GetWildcard(blueName)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		return r.fail(msgDoorNoWildcard)
	case err != nil:
		return r.regErr(err)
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
	return r.addFixed(name, o, "")
}

// modeNote says what the mode of a name means for the service behind it;
// owner is the account that owns the name, if any.
func (r *runner) modeNote(n registry.Name, owner *grant.Account) {
	who := "root"
	if owner != nil {
		who = "the account " + owner.Name
	}
	if n.Door {
		r.say("A door name is unlisted, not secret: anyone who learns it can reach what it leads to, subject to its mode.")
	}
	switch {
	case n.Mode.HasKey():
		route := ""
		if n.Route != nil {
			route = n.Route.Path
		}
		if n.Mode.HasLink() {
			r.say("A link and key name: once it is active, nobody reaches the service without a link or a key. %s makes a link with `portal-blue link new` and a key with `portal-blue key new %s` on the private machine.", who, n.Name)
		} else {
			r.say("A key name: once it is active, a program reaches the service only with a key. %s makes one with `portal-blue key new %s` on the private machine.", who, n.Name)
		}
		r.say("The client's address is https://%s/<key>%s. Keep that address out of logs.", n.Name, route)
	case n.Mode == grant.ModeOpen:
		r.say("Warning: once the name is active, a service that trusts local callers is exposed to the whole internet.")
	case owner != nil:
		r.say("A link name: once it is active, nobody reaches the service without a link, which the account %s makes on the private machine (`portal-blue link new`).", owner.Name)
	default:
		r.say("A link name with no account: once it is active, nobody reaches the service without a link, which only root makes on the private machine (`portal-blue link new`).")
	}
}

// under returns the fixed and random names under a wildcard; none for any
// other name.
func (r *runner) under(w registry.Name) ([]registry.Name, error) {
	if w.Kind != registry.KindWildcard {
		return nil, nil
	}
	all, err := r.reg.ListNames(w.Blue)
	if err != nil {
		return nil, err
	}
	var out []registry.Name
	for _, n := range all {
		if n.Kind == registry.KindFixed || n.Kind == registry.KindRandom {
			out = append(out, n)
		}
	}
	return out, nil
}

// checkWildcard looks up a wildcard's three records and returns the fixed
// text of the first check that fails, or "" if all pass: a probe name under
// the wildcard has the tunnel's address records, the challenge name is
// delegated to the tunnel name and to no other, and the CAA records at the
// label are exactly the one that was printed.
func (r *runner) checkWildcard(n registry.Name, b registry.Blue, red registry.Red) string {
	base, err1 := names.Parse(strings.TrimPrefix(n.Name, "*."))
	probe, err2 := names.Parse("probe." + strings.TrimPrefix(n.Name, "*."))
	if err1 != nil || err2 != nil {
		return msgLookup
	}
	if why := r.checkAddresses(probe, red, msgNoWildAddress, msgWildDiffer); why != "" {
		return why
	}
	if why := r.checkDelegation(base, red); why != "" {
		return why
	}
	return r.checkCAA(base, b.WildcardPair(), "dns-01")
}

// checkDelegation looks up the name servers of the challenge name under base
// and returns the fixed text of the check that fails, or "" if they are
// exactly the tunnel name. No name servers of its own, whatever the wildcard's
// address record answers for the name, is no delegation.
func (r *runner) checkDelegation(base names.Name, red registry.Red) string {
	tn, err := names.Parse("tunnel." + red.Zone)
	if err != nil {
		return msgLookup
	}
	cr, ok := r.env.Resolver.(ChallengeResolver)
	if !ok {
		return msgLookup
	}
	ns, err := cr.ChallengeNameServers(r.ctx, base)
	switch {
	case errors.Is(err, ErrNotValidated):
		return msgUnvouched
	case errors.Is(err, ErrNoSuchName):
		return msgNoDelegation
	case err != nil:
		return msgLookup
	case len(ns) == 0:
		return msgNoDelegation
	case len(ns) != 1 || ns[0] != tn:
		return msgWrongDelegation
	}
	return ""
}

// wildcardDNS is what `check` compares of an active wildcard: the fixed text
// of what is wrong with its CAA records, and of what is wrong with its
// delegation, each "" if right.
func (r *runner) wildcardDNS(n registry.Name, b registry.Blue, red registry.Red) (caa, delegation string) {
	base, err := names.Parse(strings.TrimPrefix(n.Name, "*."))
	if err != nil {
		return msgLookup, msgLookup
	}
	return r.checkCAA(base, b.WildcardPair(), "dns-01"), r.checkDelegation(base, red)
}

// listLine is a line of `name list`: the name, its machine, its mode, its port,
// its account and its state, tab-separated. A wildcard has no mode, shows its
// port block, or "-" if it has none, and its account. A fixed name shows its
// mode and port. A random name is open and shows its wildcard's port block.
// A fixed or random name shows its wildcard's account, which owns it.
func listLine(n, wild registry.Name) string {
	mode, port, owner := string(n.Mode), "-", n.Account
	dest := func(n registry.Name) string {
		if n.Dest.Kind == registry.DestSocket {
			return "socket " + n.Socket
		}
		return "port " + strconv.Itoa(n.Port)
	}
	block := "-"
	if wild.BlockFirst > 0 {
		block = strconv.Itoa(wild.BlockFirst) + "-" + strconv.Itoa(wild.BlockLast)
	}
	switch n.Kind {
	case registry.KindStatic:
		port = dest(n)
	case registry.KindWildcard:
		mode, port = "-", block
		if n.BlockFirst > 0 {
			port = strconv.Itoa(n.BlockFirst) + "-" + strconv.Itoa(n.BlockLast)
		}
	case registry.KindFixed:
		port, owner = dest(n), wild.Account
	case registry.KindRandom:
		port, owner = block, wild.Account
	}
	acct := "-"
	if owner != nil {
		acct = owner.Name + ":" + strconv.FormatUint(uint64(owner.UID), 10)
	}
	if n.Kind == registry.KindStatic && n.Mode.Protected() && n.Account == nil {
		acct = "- (needs an account: remove and add again with --account)"
	}
	fields := []string{n.Name, n.Blue, mode, port, acct, string(n.State)}
	if n.Door {
		fields = append(fields, "door")
	}
	return strings.Join(fields, "\t")
}
