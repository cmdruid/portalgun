package admin

import (
	"fmt"
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/notify"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The limits `check` judges by, in seconds (SPEC §9).
const (
	reportMaxAge     = 86_400                  // a report older than this is stale
	reportMaxAhead   = registry.MaxReportAhead // a report dated further ahead than this
	pairedGrace      = 86_400                  // how long a new machine may go without a report
	takeGrace        = 3600                    // how long after its signing a machine may take to take a new grant (N-42)
	signedMaxAge     = 26 * 3600               // how long a machine may go without a grant signed for it (N-42)
	disconnectedFor  = 259_200                 // red's word: disconnected this long
	certMinLeft      = 172_800                 // a certificate with less left than this
	certMaxFailures  = 3
	nameGrace        = 3600 // how long a new name may go without a certificate
	maxOutsideLength = 200
	// cutMarker ends a value the display rule cut: no name, socket
	// or method holds a bracket, and a value that was not cut is never longer
	// than maxOutsideLength, so a cut value never reads as one that was not.
	cutMarker = "[cut]"
)

// readState says how reading one red back came out.
type readState int

const (
	readOK       readState = iota
	readFailed             // the transport failed
	readUnusable           // the document is not one this program reads
)

// checkFacts is everything `check` gathered, as plain data: judge decides
// from nothing else (no network, no disk, no clock).
type checkFacts struct {
	// Now is the admin's clock, Unix seconds.
	Now  int64
	Reds []redFacts
}

// redFacts is what was gathered about one red, in ascending order of
// Name, with its blue machines in ascending order of Name.
type redFacts struct {
	Name, Zone string
	Pending    bool
	LastPush   registry.Push
	Read       readState
	// Statements are the tunnel statements the registry issued, newest first.
	Statements []registry.Issued
	// NameServers and DS are the zone's recorded lists.
	NameServers, DS []string
	// The zone's records as looked up; a Failed flag means the lookup failed.
	// An Unvouched flag means the resolver answered without vouching for
	// the answer (ErrNotValidated); the lookup is then not Failed.
	CAA          []CAARecord
	CAAFailed    bool
	CAAUnvouched bool
	NSFound      []string
	NSFailed     bool
	NSUnvouched  bool
	DSFound      []string
	DSFailed     bool
	DSUnvouched  bool
	Blues        []blueFacts
}

// blueFacts is what was gathered about one blue.
type blueFacts struct {
	Name string
	// Added is when it was added, 0 if not recorded.
	Added int64
	// Issued are the grants the registry issued for it, newest first.
	Issued []registry.Issued
	// ExpectedInRed: the last push was accepted and listed its grant as not
	// left out, so red's status must have an entry for it.
	ExpectedInRed bool
	// LeftOut is red's reason when red left its grant out of the last
	// accepted push; LeftOutNow says it did.
	LeftOutNow bool
	LeftOut    string
	// What red says: Entry is true if red's document has an entry for it.
	Entry         bool
	Connected     bool
	LastConnected int64
	Displaced     int
	// RelayBad: red relayed something as the report that is not this
	// machine's. RelayOld: red relayed a report older than one already seen.
	RelayBad, RelayOld bool
	// RelayAhead: red relayed a report of this machine dated more than
	// reportMaxAhead ahead of the admin's clock, which was not kept.
	RelayAhead bool
	// Report is the newest report the registry holds, or nil.
	Report *grant.Report
	// ServedElsewhere: the report lists, as served, a name the registry
	// gives to another machine.
	ServedElsewhere bool
	// Unconfined is the machine's choice at set-up as the registry holds it:
	// true when it was set up with --allow-unconfined (D-2, D-14).
	Unconfined bool
	// Memory is what check saw last time, if anything.
	Memory    registry.CheckMemory
	HasMemory bool
	// Names are the active names, in ascending order, with the fixed text
	// of the check each failed ("" if none).
	Names []nameFacts
}

type nameFacts struct {
	Name    string
	Failure string
	// Wildcard: the name is a wildcard, whose certificate the machine reports
	// under a name this program does not know; it is not held to the rule
	// that a machine reports a certificate for each name.
	Wildcard bool
	// Active is when the name's current holding began, Unix seconds.
	Active int64
}

// outside shows text that came from a report or from red: printable ASCII
// only, cut to 200 characters and then marked, in brackets after the word
// reported.
func outside(s string) string {
	return "reported [" + shown(s) + "]"
}

// shown is the display rule's cleaning alone: printable ASCII only, and a
// value longer than 200 characters cut to 200 and followed by cutMarker. A
// table whose columns are fields of a report uses it, with no brackets,
// because a column is plainly a report's.
func shown(s string) string {
	s = notify.Clean(s)
	if len(s) > maxOutsideLength {
		s = s[:maxOutsideLength] + cutMarker
	}
	return s
}

// whole is shown without the cut: the display rule's cleaning alone. A
// portal's name and a socket's path, both checked by the grant's rules
// before they reach a report, are never cut.
func whole(s string) string { return notify.Clean(s) }

// judgeFindings returns the findings, in order: for each red its own, then its zone's,
// then for each of its machines theirs, at most maxMachineFindings and a
// last that says how many more.
func judgeFindings(in checkFacts) []string {
	var out []string
	for _, g := range judgeGroups(in) {
		out = append(out, g...)
	}
	return out
}

// judgeGroups returns the findings of judgeFindings in groups: for each red
// one of its own and its zone's, then one for each of its machines.
func judgeGroups(in checkFacts) [][]string {
	var groups [][]string
	for _, red := range in.Reds {
		var out []string
		subject := "gateway " + red.Name
		add := func(s, text string) { out = append(out, s+": "+text) }
		switch red.Read {
		case readFailed:
			add(subject, "could not be read back")
		case readUnusable:
			add(subject, "gave no usable status")
		}
		if red.Pending {
			add(subject, "a change is pending push")
		}
		if red.LastPush.Attempted {
			switch red.LastPush.Outcome {
			case registry.OutcomeAccepted:
			case registry.OutcomeRefused:
				add(subject, "the last push was refused, "+outside(red.LastPush.Detail))
			default:
				// A weekly push that changes nothing leaves nothing pending;
				// if it did not go through, the grants are not renewed.
				add(subject, "the last push did not go through")
			}
		}
		out = append(out, judgeZone(red)...)
		groups = append(groups, out)
		for _, b := range red.Blues {
			groups = append(groups, capMachine(b.Name, judgeBlue(in.Now, red, b)))
		}
	}
	return groups
}

// judgeZone judges the DNS records of a red's zone.
func judgeZone(red redFacts) []string {
	var out []string
	add := func(text string) { out = append(out, "zone "+red.Zone+": "+text) }
	// A lookup the resolver did not vouch for is said once, and its records
	// are not compared: they are not known.
	recorded := len(red.NameServers) > 0 && len(red.DS) > 0
	if red.CAAUnvouched || recorded && (red.NSUnvouched || red.DSUnvouched) {
		add(msgUnvouched)
	}
	switch {
	case red.CAAUnvouched:
	case red.CAAFailed:
		add("the CAA records could not be looked up")
	case !forbidsAll(red.CAA):
		add("the CAA records are not the single record that forbids all issuance")
	}
	if !recorded {
		add("no name servers and DS records are recorded")
		return out
	}
	switch {
	case red.NSUnvouched:
	case red.NSFailed:
		add("the name servers could not be looked up")
	case !slices.Equal(red.NSFound, red.NameServers):
		add("the name servers are not the ones recorded")
	}
	switch {
	case red.DSUnvouched:
	case red.DSFailed:
		add("the DS records could not be looked up")
	case !slices.Equal(red.DSFound, red.DS):
		add("the DS records are not the ones recorded")
	}
	return out
}

// forbidsAll reports whether recs is exactly one record: flag 0, tag issue,
// and a value with no issuer and no parameters.
func forbidsAll(recs []CAARecord) bool {
	if len(recs) != 1 || recs[0].Flag != 0 || recs[0].Tag != "issue" {
		return false
	}
	v, err := ParseCAAValue(recs[0].Value)
	return err == nil && v.Issuer == "" && len(v.Params) == 0
}

// findIssued returns the index of the issued row with this hash, or -1.
func findIssued(list []registry.Issued, h grant.Held) int {
	return slices.IndexFunc(list, func(i registry.Issued) bool { return i.Held.Hash == h.Hash })
}

// judgeBlue judges one machine.
func judgeBlue(now int64, red redFacts, b blueFacts) []string {
	var out []string
	add := func(text string) { out = append(out, "machine "+b.Name+": "+text) }
	rep := b.Report

	if b.RelayBad {
		add("the gateway relayed something that is not this machine's report")
	}
	if b.RelayOld {
		add("the gateway relayed a report older than one already seen")
	}
	if b.ServedElsewhere {
		add(msgServedElsewhere)
	}
	if red.Read == readOK && b.ExpectedInRed && !b.Entry {
		add("the gateway's status has no entry for this machine, though its grant was accepted")
	}
	if rep == nil {
		if b.Added == 0 || now-b.Added > pairedGrace {
			add("has no report and was paired more than a day ago")
		}
	} else if now-rep.Time > reportMaxAge {
		add("its newest report is more than a day old")
	}
	if b.RelayAhead || rep != nil && rep.Time-now > reportMaxAhead {
		add("its newest report is dated ahead of the admin's clock: its clock is ahead, or the admin's is behind")
	}
	if f := networkFinding(!b.Unconfined, rep); f != "" {
		add(f)
	}

	// What it holds against what the registry issued. An hour after the
	// newest grant was signed, a machine whose newest report does not hold
	// it has not taken it, whatever that report's age: a machine that stops
	// reporting (one that cannot read the grant's format, say) is said so
	// within the hour.
	if len(b.Issued) > 0 && now-b.Issued[0].Signed > signedMaxAge {
		add("no grant has been signed for it for more than 26 hours; is portalgun-push.timer running?")
	}
	if len(b.Issued) > 0 && rep != nil {
		newest := b.Issued[0]
		late := now > newest.Signed+takeGrace
		switch {
		case rep.Grant == nil:
			if late {
				add("has not taken its newest grant")
			}
		default:
			i := findIssued(b.Issued, *rep.Grant)
			switch {
			case i < 0:
				add("holds a grant the registry never issued")
			case i > 0:
				if late {
					add("has not taken its newest grant")
				}
			}
			if i >= 0 {
				g := b.Issued[i]
				if now > g.Signed+(g.Expires-g.Signed)/2 {
					add("its grant is past half its life")
				}
			}
		}
	}
	if len(red.Statements) > 0 && rep != nil {
		newest := red.Statements[0]
		late := now > newest.Signed+takeGrace
		switch {
		case rep.Statement == nil:
			if late {
				add("has not taken its newest tunnel statement")
			}
		default:
			i := findIssued(red.Statements, *rep.Statement)
			switch {
			case i < 0:
				add("holds a tunnel statement the registry never issued")
			case i > 0 && late:
				add("has not taken its newest tunnel statement")
			}
		}
	}

	// Counts and state, against what check saw last time.
	if rep != nil {
		var rose []string
		if rep.Counts.GrantsRefused > b.Memory.GrantsRefused {
			rose = append(rose, "refusals")
		}
		if rep.Counts.Displacements > b.Memory.Displacements {
			rose = append(rose, "displacements")
		}
		if rep.Counts.Alarms > b.Memory.Alarms {
			rose = append(rose, "alarms")
		}
		if len(rose) > 0 {
			add("counts have risen since the last check: " + strings.Join(rose, ", "))
		}
		if b.HasMemory && b.Memory.StateCreated != 0 && b.Memory.StateCreated != rep.StateCreated {
			add("has new state")
		}
	}
	if red.Read == readOK && b.Entry {
		if b.Displaced > 0 && uint64(b.Displaced) > b.Memory.RedDisplaced {
			add("the gateway says second tunnels have displaced it more often since the last check")
		}
		if !b.Connected {
			long := b.LastConnected > 0 && now-b.LastConnected > disconnectedFor
			never := b.LastConnected == 0 && (b.Added == 0 || now-b.Added > disconnectedFor)
			if long || never {
				add("the gateway says it has been disconnected for more than three days")
			}
		}
	}
	if b.LeftOutNow {
		add("the gateway left its grant out of the last accepted push, " + outside(b.LeftOut))
	}
	if rep != nil {
		for _, c := range rep.Certificates {
			// A wildcard's certificate is named as it is issued, "*.<name>".
			cn := c.Name
			if c.Wildcard {
				cn = "*." + cn
			}
			if c.NotAfter != 0 && c.NotAfter-now < certMinLeft {
				add("the certificate for " + cn + " has less than two days left")
			}
			if c.Failures >= certMaxFailures {
				text := "the certificate for " + cn + " has failed three attempts or more in a row"
				if c.LastError != "" {
					text += ", " + outside(c.LastError)
				}
				add(text)
			}
		}
	}
	for _, n := range b.Names {
		if n.Failure != "" {
			out = append(out, "portal "+n.Name+": "+n.Failure)
		}
		if !n.Wildcard && servesNothing(now, rep, n) {
			out = append(out, "portal "+n.Name+": its machine reports no certificate for it")
		}
	}
	return out
}

// servesNothing reports whether an active name has been active for more than
// nameGrace, the machine's newest report was made more than nameGrace after
// it became active (a report from before cannot know the name), and that
// report lists no certificate for it that expires after now.
func servesNothing(now int64, rep *grant.Report, n nameFacts) bool {
	if rep == nil || now-n.Active <= nameGrace || rep.Time-n.Active <= nameGrace {
		return false
	}
	for _, c := range rep.Certificates {
		if certName(c) == n.Name && c.NotAfter > now {
			return false
		}
	}
	return true
}

// certName is the name a certificate is issued for: its name, or for a
// wildcard certificate "*." and its name, as a wildcard portal is named in
// the registry (P-C9).
func certName(c grant.Certificate) string {
	if c.Wildcard {
		return "*." + c.Name
	}
	return c.Name
}

// memoryAfter is what check remembers of a machine once it has judged it; ok
// is false for a machine with no report, which is left as it was.
func memoryAfter(now int64, b blueFacts) (registry.CheckMemory, bool) {
	if b.Report == nil {
		return registry.CheckMemory{}, false
	}
	m := registry.CheckMemory{
		GrantsRefused: b.Report.Counts.GrantsRefused,
		Displacements: b.Report.Counts.Displacements,
		Alarms:        b.Report.Counts.Alarms,
		RedDisplaced:  b.Memory.RedDisplaced,
		StateCreated:  b.Report.StateCreated,
		At:            now,
	}
	if b.Entry {
		m.RedDisplaced = uint64(max(b.Displaced, 0))
	}
	return m, true
}

// maxMachineFindings is the most findings one machine contributes to
// check (SPEC §8, "A compromised machine"). What a machine reports is its
// own word, so a hostile report could otherwise fill check with findings
// about itself; past this many, one fixed finding says how many more were
// left out (msgMoreFindings).
const maxMachineFindings = 20

// msgServedElsewhere is the finding of a machine whose report lists, as
// served, a name the registry gives to another machine; status marks each
// such name with wordNotMine.
const msgServedElsewhere = "it reports that it serves a name the registry gives to another machine; portalgun status marks it " + wordNotMine

// wordNotMine is what status prints, in place of a portal's state, for a
// name a machine reports it serves that the registry gives to another.
const wordNotMine = "not this machine's"

// msgMoreFindings is the last finding of a machine that had more than
// maxMachineFindings: %d is how many more.
const msgMoreFindings = "%d more findings about this machine were left out; portalgun status shows its report"

// msgMoreLines is the last line given to the notify program when the
// findings are more than it is given: %d is how many were left out.
const msgMoreLines = "%d more findings were left out; portalgun check prints them all"

// capMachine cuts the findings of machine name to maxMachineFindings, and
// then adds msgMoreFindings.
func capMachine(name string, fs []string) []string {
	if len(fs) <= maxMachineFindings {
		return fs
	}
	more := len(fs) - maxMachineFindings
	return append(fs[:maxMachineFindings:maxMachineFindings], "machine "+name+": "+fmt.Sprintf(msgMoreFindings, more))
}

// notifyLines is what the notify program is given: the findings, cut
// fairly across gateways and machines to notify.MaxLines lines (fairCut).
func notifyLines(in checkFacts) []string {
	return fairCut(judgeGroups(in), notify.MaxLines)
}

// fairCut returns the groups' lines in order. If they are more than most,
// it keeps most-1 of them and ends with msgMoreLines: each group keeps the
// same share, the largest that fits, a group with fewer lines than that
// keeping all of its own, and the lines still free go one each to the
// earliest groups with more. So no group is cut while a larger one keeps
// more than it does, and none is left out while another keeps two.
func fairCut(groups [][]string, most int) []string {
	total, longest := 0, 0
	for _, g := range groups {
		total += len(g)
		longest = max(longest, len(g))
	}
	if total <= most {
		var out []string
		for _, g := range groups {
			out = append(out, g...)
		}
		return out
	}
	budget := most - 1
	kept := func(share int) int {
		n := 0
		for _, g := range groups {
			n += min(len(g), share)
		}
		return n
	}
	share := 0
	for share < longest && kept(share+1) <= budget {
		share++
	}
	spare := budget - kept(share)
	out := make([]string, 0, most)
	for _, g := range groups {
		n := min(len(g), share)
		if len(g) > share && spare > 0 {
			n++
			spare--
		}
		out = append(out, g[:n]...)
	}
	return append(out, fmt.Sprintf(msgMoreLines, total-len(out)))
}
