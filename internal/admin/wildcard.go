package admin

import (
	"errors"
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
	msgNoRandomName       = "a random name could not be made"
	msgUnlistedNoWildcard = "refused: an unlisted portal is a name under the machine's wildcard, and this machine has none"
	msgNoAccountSign      = "refused: this portal is not public and has no account, so no grant is signed: close it with `portalgun close` and open it again with --account <name>:<number>"
)

// parseMachineWildcard reads `machine wildcard <machine> --label <label>
// [--account <name>:<number>]`: the wildcard `*.<label>.<zone>`, the zone
// that of the machine's gateway. An account is required unless the machine
// has an issuer account, but a missing one is a refusal when the command
// runs, not a usage error.
func parseMachineWildcard(rest []string) parsed {
	fs := newFlagSet("machine wildcard")
	label := fs.String("label", "", "")
	account := fs.String("account", "", "")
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
		return r.addWildcard("*."+lbl+"."+red.Zone, machine, acct)
	}}
}

// addWildcard is `machine wildcard`. A new wildcard is recorded pending, and
// the three records are printed.
//
// The account may be left out only when the machine has an issuer account. A
// wildcard with no account needs a grant of format 2, so the machine and its
// gateway must read it before anything changes (R-2).
func (r *runner) addWildcard(name, blueName string, acct *grant.Account) int {
	if acct == nil {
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
	if err := r.reg.AddWildcard(name, blueName, acct, r.now()); err != nil {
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
	r.logAction("machine wildcard " + b.Name + " " + n.Name)
	r.say("Add these three records:")
	for _, line := range wildcardRecords(n, b) {
		r.say("%s", line)
	}
	r.say("The wildcard is pending until `portalgun verify` finds them.")
	r.say("Warning: once the wildcard is active, a service that trusts local callers is exposed to the whole internet through any public portal under it.")
	if n.State == registry.StateActive {
		return r.signAndPush(red.Name)
	}
	r.say("Next: portalgun verify '%s'", n.Name)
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

// under returns the fixed names under a wildcard; none for any other name.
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
		if n.Kind == registry.KindFixed {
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
// its account and its state, tab-separated. A wildcard has no mode and no
// port, and shows its account. A fixed name shows its mode and port. An
// unlisted portal shows its own account; any other fixed name, its
// wildcard's, which owns it.
func listLine(n, wild registry.Name) string {
	mode, port, owner := accessWord(n.Mode), "-", n.Account
	dest := func(n registry.Name) string {
		if n.Dest.Kind == registry.DestSocket {
			return "socket " + n.Socket
		}
		return "port " + strconv.Itoa(n.Port)
	}
	switch n.Kind {
	case registry.KindStatic:
		port = dest(n)
	case registry.KindWildcard:
		mode = "-"
	case registry.KindFixed:
		port = dest(n)
		if !n.Door || n.Account == nil {
			owner = wild.Account
		}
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
