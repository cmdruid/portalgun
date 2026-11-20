package admin

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/notify"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
)

// portalRead is what reading back one blue gave.
type portalRead struct {
	blue registry.Blue
	// entry is red's entry for the machine, nil if red has none or could not
	// be read.
	entry              *push.PortalStatus
	relayBad, relayOld bool
	// relayAhead: what red relayed is the machine's report but is dated
	// more than reportMaxAhead ahead of the admin's clock; it was not kept.
	relayAhead bool
	// relayCurrent: what red relayed in this reading is the machine's report,
	// was accepted, and is the newest kept: the one in report.
	relayCurrent bool
	// report is the newest stored report that opens under the registry's
	// key for the machine, nil if there is none.
	report *grant.Report
	// seen is when the admin saw it.
	seen int64
}

// redRead is what reading back one red gave.
type redRead struct {
	red     registry.Red
	state   readState
	portals []portalRead
}

// openReport opens an envelope under the machine key the registry holds and
// checks that the report names that key.
func openReport(envelope []byte, b registry.Blue) (*grant.Report, bool) {
	key, err := signed.ParsePublicKey(signed.Ed25519, b.Pair.PortalKey)
	if err != nil {
		return nil, false
	}
	payload, err := signed.Open(signed.Report, envelope, key, grant.MaxReport)
	if err != nil {
		return nil, false
	}
	rep, err := grant.ParseReport(payload)
	if err != nil || rep.PortalKey != b.Pair.PortalKey {
		return nil, false
	}
	return rep, true
}

// readBack reads one red's status and keeps the reports that are
// blue's own. Only a registry failure is an error.
func (r *runner) readBack(red registry.Red) (redRead, error) {
	rr := redRead{red: red}
	blues, err := r.reg.ListBlues(red.Name)
	if err != nil {
		return rr, err
	}
	var st *push.Status
	raw, terr := r.env.Transport.Status(r.ctx, red.Destination)
	if terr != nil {
		rr.state = readFailed
	} else if st, err = push.ParseStatus(raw); err != nil {
		rr.state = readUnusable
		st = nil
	}
	byKey := map[string]*push.PortalStatus{}
	if st != nil {
		for i := range st.Portals {
			byKey[st.Portals[i].PortalKey] = &st.Portals[i]
		}
	}
	for _, b := range blues {
		pr := portalRead{blue: b, entry: byKey[b.Pair.PortalKey]}
		if pr.entry != nil && len(pr.entry.Report) > 0 {
			envelope := []byte(pr.entry.Report)
			rep, ok := openReport(envelope, b)
			now := r.now()
			switch {
			case !ok:
				pr.relayBad = true
			case rep.Time-now > reportMaxAhead:
				// Reported as found, never kept as the newest: one report
				// from a clock far ahead would otherwise make every
				// honest one after it look older.
				pr.relayAhead = true
			default:
				kept, err := r.reg.SaveReport(b.Name, envelope, rep.Time, now)
				switch {
				case errors.Is(err, registry.ErrInvalid):
					pr.relayBad = true
				case err != nil:
					return rr, err
				case kept:
					pr.relayCurrent = true
				default:
					old, ok, err := r.reg.ReportAt(b.Name, now)
					if err != nil {
						return rr, err
					}
					if ok && old.Time > rep.Time {
						pr.relayOld = true
					}
					// The same report relayed again is still the newest.
					pr.relayCurrent = ok && bytes.Equal(old.Envelope, envelope)
				}
			}
		}
		stored, ok, err := r.reg.ReportAt(b.Name, r.now())
		if err != nil {
			return rr, err
		}
		if ok {
			if rep, good := openReport(stored.Envelope, b); good {
				pr.report, pr.seen = rep, stored.Seen
			}
		}
		rr.portals = append(rr.portals, pr)
	}
	return rr, nil
}

// readAll reads back the given red gateways.
func (r *runner) readAll(reds []registry.Red) ([]redRead, error) {
	var out []redRead
	for _, red := range reds {
		rr, err := r.readBack(red)
		if err != nil {
			return nil, err
		}
		out = append(out, rr)
	}
	return out, nil
}

// ---- status ----

func parseStatus(rest []string) parsed {
	pos, ok := parseMixed(newFlagSet("status"), rest)
	if !ok || len(pos) > 1 {
		return usageErr("")
	}
	return parsed{act: func(r *runner) int {
		var reds []registry.Red
		if len(pos) == 1 {
			red, err := r.reg.GetRed(pos[0])
			if err != nil {
				return r.regErr(err)
			}
			reds = []registry.Red{red}
		} else {
			var err error
			if reds, err = r.reg.ListReds(); err != nil {
				return r.regErr(err)
			}
		}
		return r.cmdStatus(reds)
	}}
}

// when is a time as RFC 3339 UTC, or "never" for 0.
func when(t int64) string {
	if t <= 0 {
		return "never"
	}
	return rfc3339(t)
}

func (r *runner) cmdStatus(reds []registry.Red) int {
	reads, err := r.readAll(reds)
	if err != nil {
		return r.regErr(err)
	}
	code := exitOK
	for _, rr := range reads {
		switch rr.state {
		case readFailed:
			r.say("gateway %s: could not be read back", rr.red.Name)
			code = exitFail
		case readUnusable:
			r.say("gateway %s: gave no usable status", rr.red.Name)
			code = exitFail
		default:
			r.say("gateway %s: read back", rr.red.Name)
		}
		statements, err := r.reg.IssuedStatements(rr.red.Name)
		if err != nil {
			return r.regErr(err)
		}
		for _, p := range rr.portals {
			issued, err := r.reg.IssuedGrants(p.blue.Name)
			if err != nil {
				return r.regErr(err)
			}
			creds, err := r.reg.Credentials(p.blue.Name)
			if err != nil {
				return r.regErr(err)
			}
			r.printPortal(p, issued, statements)
			r.printChoices(p.blue, p.report)
			r.printCredentials(p.blue.Name, creds, p.report)
		}
	}
	return code
}

// issuedWord says whether a held grant or statement is one the registry
// issued, and the newest; when it is not the newest, it names the serial of
// the newest the registry issued.
func issuedWord(list []registry.Issued, h grant.Held) string {
	i := findIssued(list, h)
	switch {
	case i == 0:
		return "the newest issued"
	case i > 0:
		return fmt.Sprintf("issued, but not the newest (serial %d)", list[0].Held.Serial)
	case len(list) > 0:
		return fmt.Sprintf("never issued by the registry (the newest issued is serial %d)", list[0].Held.Serial)
	}
	return "never issued by the registry"
}

func (r *runner) printPortal(p portalRead, issued, statements []registry.Issued) {
	name := p.blue.Name
	if p.entry == nil {
		r.say("machine %s: the gateway has no entry for it", name)
	} else {
		conn := "not connected"
		if p.entry.Connected {
			conn = "connected"
		}
		r.say("machine %s: the gateway says %s, last connected %s, displaced %d times (the gateway's word)",
			name, conn, when(p.entry.LastConnected), p.entry.Displaced)
	}
	if p.relayBad {
		r.say("machine %s: the gateway relayed something that is not this machine's report", name)
	}
	if p.relayOld {
		r.say("machine %s: the gateway relayed a report older than one already seen", name)
	}
	if p.relayAhead {
		r.say("machine %s: the gateway relayed a report dated ahead of the admin's clock; it was not kept", name)
	}
	rep := p.report
	if rep == nil {
		r.say("machine %s: no report", name)
		return
	}
	r.say("machine %s: newest report made %s, seen %s, state created %s", name,
		rfc3339(rep.Time), rfc3339(p.seen), rfc3339(rep.StateCreated))
	switch {
	case rep.Grant == nil && len(issued) > 0:
		r.say("machine %s: holds no grant; the newest issued is serial %d", name, issued[0].Held.Serial)
	case rep.Grant == nil:
		r.say("machine %s: holds no grant", name)
	default:
		r.say("machine %s: holds grant serial %d, %s", name, rep.Grant.Serial, issuedWord(issued, *rep.Grant))
	}
	if rep.Statement == nil {
		r.say("machine %s: holds no tunnel statement", name)
	} else {
		r.say("machine %s: holds tunnel statement serial %d, %s", name, rep.Statement.Serial,
			issuedWord(statements, *rep.Statement))
	}
	r.say("machine %s: refusals %d, displacements %d, alarms %d", name,
		rep.Counts.GrantsRefused, rep.Counts.Displacements, rep.Counts.Alarms)
	if rf := rep.LastRefusal; rf != nil {
		r.say("machine %s: last refusal at %s of a %s, serial %d, %s", name,
			rfc3339(rf.Time), rf.What, rf.Serial, outside(rf.Reason))
	}
	for _, c := range rep.Certificates {
		line := fmt.Sprintf("machine %s: certificate %s", name, c.Name)
		if c.Wildcard {
			line += " (wildcard)"
		}
		line += fmt.Sprintf(": expires %s, last attempt %s, failures %d", when(c.NotAfter), when(c.LastAttempt), c.Failures)
		if c.LastError != "" {
			line += ", last error " + outside(c.LastError)
		}
		r.say("%s", line)
	}
	// The report was verified and validated: its names are names, its
	// destinations are ports or plain paths, its words
	// fixed words, all in name order. shown cleans them again, so
	// nothing from the report is printed raw.
	portLine := false
	for _, v := range rep.Served {
		// The state is the registry's, as list prints it; "-" for a name the
		// registry does not hold. A wildcard portal is shown by its
		// registry's name, "*." and the entry's (P-C12).
		state, restricted, held := "-", false, false
		if n, err := r.reg.GetName(servedName(v)); err == nil {
			state, restricted, held = stateWord(n), n.Access.Restricted(), true
			if n.Blue != name {
				// What the machine says it serves is its own word; the
				// registry gives this name to another machine.
				state, restricted, held = wordNotMine, false, false
			}
		}
		line := fmt.Sprintf("machine %s: serves %s: %s, ", name, whole(servedName(v)), state)
		if v.Socket != "" {
			line += "socket " + whole(v.Socket)
			if v.Path != "" {
				line += ", path " + shown(v.Path)
			}
		} else {
			// An open portal is public anyway: the warning is for a
			// restricted one, and for a name the registry does not hold,
			// which cannot be known to be open.
			line += fmt.Sprintf("port %d", v.Port)
			if restricted || !held {
				line += ", reachable by any local account"
			}
			if restricted {
				portLine = true
			}
		}
		if v.Connect != "" {
			line += ", last connection " + shown(v.Connect)
		}
		r.say("%s", line)
	}
	if portLine {
		r.say("machine %s: %s", name, msgPortLine)
	}
}

// servedName is the registry's name of what a report says a machine serves:
// the name, or for a wildcard portal "*." and its entry's name (P-C12).
func servedName(v grant.Served) string {
	if v.Wildcard {
		return "*." + v.Name
	}
	return v.Name
}

// printChoices prints machine b's two choices as the registry holds them
// (D-1, D-2), and, with a report, what the report says of the network
// (D-14): that its unit does not confine the network, or, with no network
// field, that its start-up test found that it does; and plainly when the
// registry and the report disagree (networkFinding).
func (r *runner) printChoices(b registry.Blue, rep *grant.Report) {
	r.say("machine %s: %s", b.Name, choicesOf(b))
	if rep == nil {
		return
	}
	if rep.Network == grant.NetworkUnconfined {
		r.say("machine %s: its report says its unit does not confine the network", b.Name)
	} else {
		r.say("machine %s: %s", b.Name, msgNetworkConfinedAtStart)
	}
	if f := networkFinding(b.Pair.HostConfines, rep); f != "" {
		r.say("machine %s: %s", b.Name, f)
	}
}

// The findings of a machine's network (SPEC §6, "Proposed for phase P",
// D-14).
const (
	msgNetworkDisagrees = "the registry and its report disagree: it was set up to run only where its unit confines the network, and its report says its unit does not: " +
		"a compromised blue there reaches whatever the host's network reaches"
	msgNetworkUnconfined = "its report says its unit does not confine the network, as it was set up to allow (--allow-unconfined); set it up again, without that flag, on a host that confines it"
	msgNetworkConfined   = "the registry and its report disagree: it was set up with --allow-unconfined, and its report does not say so; set it up again without that flag"
	// msgNetworkConfinedAtStart is what a report with no network field
	// says: portal-blue tests at start-up whether its unit confines the
	// network, and refuses to run where it does not unless it was set up
	// with --allow-unconfined, whose reports say so.
	msgNetworkConfinedAtStart = "its start-up test found that its unit confines the network"
)

// networkFinding judges what machine's newest report says of its network
// against its choice at set-up, hostConfines (D-14): a report that says the
// unit does not confine the network is a finding until the machine is set
// up again, worded by whether the registry agrees; a machine set up with
// --allow-unconfined whose report does not say so is one too, as the two
// disagree. A report with no network field says the machine's start-up test
// found that its unit confines the network. No report, nothing. It returns the fixed
// text, or "". It is pure.
func networkFinding(hostConfines bool, rep *grant.Report) string {
	switch {
	case rep == nil:
		return ""
	case rep.Network == grant.NetworkUnconfined && hostConfines:
		return msgNetworkDisagrees
	case rep.Network == grant.NetworkUnconfined:
		return msgNetworkUnconfined
	case !hostConfines:
		return msgNetworkConfined
	}
	return ""
}

// printCredentials prints, for machine machine, a line for each portal
// that has keys or links (SPEC §6, "Proposed for phase N"): how many of each
// the registry holds, and the sessions of its links that the machine's
// newest report rep counts ("?" with no report). While the report says the
// machine refuses links first listed before a serial (its record of links
// was lost) and a link the registry holds was first listed before it, a line
// says so.
func (r *runner) printCredentials(machine string, creds []registry.Credential, rep *grant.Report) {
	sessions := map[string]int{}
	if rep != nil {
		for _, l := range rep.Links {
			sessions[l.ID] = l.Sessions
		}
	}
	type counts struct{ keys, links, sessions int }
	var order []string
	by := map[string]*counts{}
	lost := false
	for _, c := range creds {
		n := by[c.Name]
		if n == nil {
			n = &counts{}
			by[c.Name] = n
			order = append(order, c.Name)
		}
		if c.Kind == registry.CredentialKey {
			n.keys++
			continue
		}
		n.links++
		n.sessions += sessions[c.ID]
		lost = lost || rep != nil && c.Since > 0 && c.Since < rep.LinksFrom
	}
	for _, name := range order {
		n := by[name]
		s := "?"
		if rep != nil {
			s = strconv.Itoa(n.sessions)
		}
		r.say("machine %s: %s: keys %d, links %d, sessions %s", machine, name, n.keys, n.links, s)
	}
	if lost {
		r.say("machine %s: links first listed before grant serial %d are refused: its record of links was lost", machine, rep.LinksFrom)
	}
}

// ---- check ----

func parseCheck(rest []string) parsed {
	fs := newFlagSet("check")
	program := fs.String("notify", "", "")
	pos, ok := parseMixed(fs, rest)
	if !ok || len(pos) != 0 {
		return usageErr("")
	}
	prog := *program
	return parsed{act: func(r *runner) int { return r.cmdCheck(prog) }}
}

func (r *runner) cmdCheck(program string) int {
	if program != "" {
		if err := notify.Check(program); err != nil {
			fmt.Fprintln(r.env.Stderr, "portalgun: the notify program cannot be used; nothing was checked")
			return exitUsage
		}
	}
	reds, err := r.reg.ListReds()
	if err != nil {
		return r.regErr(err)
	}
	reads, err := r.readAll(reds)
	if err != nil {
		return r.regErr(err)
	}
	facts := checkFacts{Now: r.now()}
	for _, rr := range reads {
		rf, err := r.gather(rr)
		if err != nil {
			return r.regErr(err)
		}
		facts.Reds = append(facts.Reds, rf)
	}
	findings := judgeFindings(facts)
	// Every lookup check makes is judged, and one the resolver did not
	// vouch for is a finding that says so.
	r.unvouchedSaid = true
	for _, rf := range facts.Reds {
		for _, b := range rf.Blues {
			if m, ok := memoryAfter(facts.Now, b); ok {
				if err := r.reg.SetCheckMemory(b.Name, m); err != nil {
					return r.regErr(err)
				}
			}
		}
	}
	if len(findings) == 0 {
		r.say("nothing needs attention")
		return exitOK
	}
	for _, f := range findings {
		r.say("%s", f)
	}
	if program != "" {
		if err := notify.Run(r.ctx, program, notifyLines(facts), 0); err != nil {
			fmt.Fprintln(r.env.Stderr, "portalgun: the notify program did not run to a good end")
		}
	}
	return exitFail
}

// gather collects the facts about one red, doing the DNS lookups.
func (r *runner) gather(rr redRead) (redFacts, error) {
	red := rr.red
	lastPush, err := r.reg.GetPush(red.Name)
	if err != nil {
		return redFacts{}, err
	}
	stmts, err := r.reg.IssuedStatements(red.Name)
	if err != nil {
		return redFacts{}, err
	}
	pushed, err := r.reg.PushedGrants(red.Name)
	if err != nil {
		return redFacts{}, err
	}
	rf := redFacts{
		Name: red.Name, Zone: red.Zone, Pending: red.Pending, LastPush: lastPush, Read: rr.state,
		Statements: stmts, NameServers: red.NameServers, DS: red.DS,
	}
	r.lookupZone(&rf)
	for _, p := range rr.portals {
		b := p.blue
		issued, err := r.reg.IssuedGrants(b.Name)
		if err != nil {
			return redFacts{}, err
		}
		bf := blueFacts{
			Name: b.Name, Added: b.Added, Issued: issued, Report: p.report,
			RelayBad: p.relayBad, RelayOld: p.relayOld, RelayAhead: p.relayAhead,
			Unconfined: !b.Pair.HostConfines,
		}
		for _, pg := range pushed {
			if pg.Blue != b.Name {
				continue
			}
			bf.ExpectedInRed = lastPush.Outcome == registry.OutcomeAccepted && !pg.LeftOut
			bf.LeftOutNow, bf.LeftOut = pg.LeftOut, pg.Reason
		}
		if p.entry != nil {
			bf.Entry, bf.Connected = true, p.entry.Connected
			bf.LastConnected, bf.Displaced = p.entry.LastConnected, p.entry.Displaced
		}
		mem, has, err := r.reg.GetCheckMemory(b.Name)
		if err != nil {
			return redFacts{}, err
		}
		bf.Memory, bf.HasMemory = mem, has
		if bf.ServedElsewhere, err = r.servedElsewhere(b.Name, p.report); err != nil {
			return redFacts{}, err
		}
		active, err := r.reg.ActiveNames(b.Name)
		if err != nil {
			return redFacts{}, err
		}
		for _, n := range active {
			hist, err := r.reg.History(n.Name)
			if err != nil {
				return redFacts{}, err
			}
			// The open holding is the newest; an active name always has one.
			since := n.Added
			if len(hist) > 0 && hist[len(hist)-1].To == nil {
				since = hist[len(hist)-1].From
			}
			switch n.Kind {
			case registry.KindStatic:
				bf.Names = append(bf.Names, nameFacts{Name: n.Name, Failure: r.checkStatic(n, b, red), Active: since})
			case registry.KindWildcard:
				// One finding for each difference: the CAA records, then
				// the delegation's name servers.
				caa, deleg := r.wildcardDNS(n, b, red)
				bf.Names = append(bf.Names,
					nameFacts{Name: n.Name, Failure: caa, Active: since, Wildcard: true},
					nameFacts{Name: n.Name, Failure: deleg, Active: since, Wildcard: true})
			case registry.KindWildPortal:
				// A wildcard's findings (P-C13); its certificate, "*." and
				// its entry's name, is looked for once, with the first.
				caa, deleg := r.wildcardDNS(n, b, red)
				bf.Names = append(bf.Names,
					nameFacts{Name: n.Name, Failure: caa, Active: since},
					nameFacts{Name: n.Name, Failure: deleg, Active: since, Wildcard: true})
			}
		}
		rf.Blues = append(rf.Blues, bf)
	}
	return rf, nil
}

// servedElsewhere reports whether rep, machine's report, lists as served a
// name the registry gives to another machine.
func (r *runner) servedElsewhere(machine string, rep *grant.Report) (bool, error) {
	if rep == nil {
		return false, nil
	}
	for _, v := range rep.Served {
		n, err := r.reg.GetName(servedName(v))
		switch {
		case errors.Is(err, registry.ErrNotFound):
		case err != nil:
			return false, err
		case n.Blue != machine:
			return true, nil
		}
	}
	return false, nil
}

// lookupZone looks up the zone's CAA, name servers and DS records.
func (r *runner) lookupZone(rf *redFacts) {
	zone, err := names.Parse(rf.Zone)
	if err != nil {
		rf.CAAFailed, rf.NSFailed, rf.DSFailed = true, true, true
		return
	}
	caa, err := r.env.Resolver.CAA(r.ctx, zone)
	switch {
	case errors.Is(err, ErrNotValidated):
		rf.CAAUnvouched = true
	case errors.Is(err, ErrNoSuchName):
	case err != nil:
		rf.CAAFailed = true
	default:
		rf.CAA = caa
	}
	ns, err := r.env.Resolver.NameServers(r.ctx, zone)
	switch {
	case errors.Is(err, ErrNotValidated):
		rf.NSUnvouched = true
	case err != nil:
		rf.NSFailed = true
	}
	for _, n := range ns {
		rf.NSFound = append(rf.NSFound, n.String())
	}
	ds, err := r.env.Resolver.DS(r.ctx, zone)
	switch {
	case errors.Is(err, ErrNotValidated):
		rf.DSUnvouched = true
	case err != nil:
		rf.DSFailed = true
	}
	rf.DSFound = slices.Compact(slices.Sorted(slices.Values(ds)))
	slices.Sort(rf.NSFound)
	rf.NSFound = slices.Compact(rf.NSFound)
}
