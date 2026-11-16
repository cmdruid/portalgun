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
	msgNoWildAddress      = "the wildcard has no address record: the probe name under it, probe, answered none"
	msgWildDiffer         = "the wildcard's addresses differ from the tunnel's"
	msgNoDelegation       = "the challenge name has no delegation to the tunnel name; an address record of the wildcard that answers for it is not one"
	msgWrongDelegation    = "the challenge name's name servers are not exactly the tunnel name"
	msgUnderWildcard      = "refused: a portal under a wildcard is active when its wildcard is; verify the wildcard"
	msgFixedGiven         = "refused: a portal under a wildcard takes no --account: the wildcard decides it"
	msgNoWildAccount      = "refused: a wildcard needs an account: --account <name>:<number>"
	msgRandomNeedsAccount = "refused: random names belong to the wildcard's account: --random needs --account <name>:<number>"
	msgWildcardOther      = "refused: this wildcard is another machine's or has another account"
	msgNoRandomName       = "a random name could not be made"
	msgUnlistedNoWildcard = "refused: an unlisted portal is a name under the machine's wildcard, and this machine has none"
	msgNoAccountSign      = "refused: this portal is not public and has no account, so no grant is signed: close it with `portalgun close` and open it again with --account <name>:<number>"
)

// parseMachineWildcard reads `machine wildcard <machine> --label <label>
// [--account <name>:<number>] [--random <n> [--ports <low>-<high>]]`: the
// wildcard `*.<label>.<zone>`, the zone that of the machine's gateway. With
// --random <n> also --ports <low>-<high> (given once; a wildcard that has its
// block needs it no more). An account is required unless the machine has an
// issuer account and no random names are asked for, but a missing one is a
// refusal when the command runs, not a usage error.
func parseMachineWildcard(rest []string) parsed {
	fs := newFlagSet("machine wildcard")
	label := fs.String("label", "", "")
	account := fs.String("account", "", "")
	random := fs.String("random", "", "")
	ports := fs.String("ports", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 1 || *label == "" {
		return usageErr("")
	}
	var acct *grant.Account
	if *account != "" {
		an, num, found := strings.Cut(*account, ":")
		if !found {
			return usageErr("an account is given with its number, which `id` shows on the private machine: <name>:<number>")
		}
		uid, err := strconv.ParseUint(num, 10, 32)
		if err != nil {
			return usageErr("the account's number must be a number")
		}
		acct = &grant.Account{Name: an, UID: uint32(uid)}
	}
	if *ports != "" && *random == "" {
		return usageErr("--ports goes with --random")
	}
	count, first, last := 0, 0, 0
	if *random != "" {
		n, err := strconv.Atoi(*random)
		if err != nil || n < 1 {
			return usageErr("--random is a number of random names, at least 1")
		}
		count = n
	}
	if *ports != "" {
		lo, hi, ok := strings.Cut(*ports, "-")
		f, err1 := strconv.Atoi(lo)
		l, err2 := strconv.Atoi(hi)
		if !ok || err1 != nil || err2 != nil || f == 0 && l == 0 {
			return usageErr("--ports is two port numbers: <low>-<high>")
		}
		first, last = f, l
	}
	machine, lbl := pos[0], *label
	return parsed{act: func(r *runner) int {
		b, err := r.reg.GetBlue(machine)
		if err != nil {
			return r.regErr(err)
		}
		red, err := r.reg.GetRed(b.Red)
		if err != nil {
			return r.regErr(err)
		}
		return r.addWildcard("*."+lbl+"."+red.Zone, machine, acct, count, first, last)
	}}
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

// addWildcard is `machine wildcard`. A new wildcard is recorded
// pending, with its random names if any, and the three records are printed.
// Run again on a wildcard that exists with --random, it adds random names to
// it and prints them, one a line.
//
// The account may be left out only when the machine has an issuer account
// and no random names are asked for: random names are the wildcard's
// account's. A wildcard with no account needs a grant of format 2, so the
// machine and its gateway must read it before anything changes (R-2).
func (r *runner) addWildcard(name, blueName string, acct *grant.Account, count, first, last int) int {
	if acct == nil {
		if count > 0 {
			return r.fail(msgRandomNeedsAccount)
		}
		b, err := r.reg.GetBlue(blueName)
		if err != nil {
			return r.regErr(err)
		}
		if !b.OwnAuthority() {
			return r.fail(msgNoWildAccount)
		}
		why, err := r.refuseNewNeed(blueName, registry.Name{Name: name, Blue: blueName, Kind: registry.KindWildcard})
		if err != nil {
			return r.regErr(err)
		}
		if why != "" {
			return r.fail(why)
		}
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
	} else if err := r.reg.AddWildcard(name, blueName, acct, fresh, first, last, r.now()); err != nil {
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
		r.logAction("machine wildcard " + b.Name + " " + n.Name + " random " + strconv.Itoa(len(fresh)))
	} else {
		r.logAction("machine wildcard " + b.Name + " " + n.Name)
		r.say("Add these three records:")
		for _, line := range wildcardRecords(n, b) {
			r.say("%s", line)
		}
		r.say("The wildcard is pending until `portalgun verify` finds them.")
		r.say("Warning: once the wildcard is active, a service that trusts local callers is exposed to the whole internet through any public portal under it.")
	}
	for _, f := range fresh {
		r.say("%s", f)
	}
	if n.State == registry.StateActive {
		return r.signAndPush(red.Name)
	}
	if !again {
		r.say("Next: portalgun verify '%s'", n.Name)
	}
	return exitOK
}

// wildcardRecords are the three records of a wildcard "*.<label>.<zone>": its
// address, the delegation of its challenge name to red, and the CAA record at
// its label that allows the wildcard's account (the machine's own unless
// `machine issuer-account` set another) and the one method.
func wildcardRecords(n registry.Name, b registry.Blue) []string {
	base := strings.TrimPrefix(n.Name, "*.")
	_, zone, _ := strings.Cut(base, ".")
	return []string{
		n.Name + ". A/AAAA <the same address records as tunnel." + zone + ".>",
		"_acme-challenge." + base + ". NS tunnel." + zone + ".",
		caaLineFor(base, b.WildcardPair(), "dns-01"),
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

// listLine is a line of `list`: the name, its machine, its access, its port,
// its account and its state, tab-separated. A wildcard has no mode, shows its
// port block, or "-" if it has none, and its account. A fixed name shows its
// mode and port. A random name is open and shows its wildcard's port block.
// An unlisted portal shows its own account; any other fixed name, and a
// random name, its wildcard's, which owns it.
func listLine(n, wild registry.Name) string {
	mode, port, owner := accessWord(n.Mode), "-", n.Account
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
		port = dest(n)
		if !n.Door || n.Account == nil {
			owner = wild.Account
		}
	case registry.KindRandom:
		port, owner = block, wild.Account
	}
	acct := "-"
	if owner != nil {
		acct = owner.Name + ":" + strconv.FormatUint(uint64(owner.UID), 10)
	}
	if n.Kind == registry.KindStatic && n.Mode.Protected() && n.Account == nil {
		acct = "- (needs an account: close and open again with --account)"
	}
	fields := []string{n.Name, n.Blue, mode, port, acct, string(n.State)}
	if n.Door {
		fields = append(fields, "unlisted")
	}
	return strings.Join(fields, "\t")
}
