package admin

import (
	"slices"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
)

// The fixed refusals when a grant would need a format that a program does
// not read (SPEC §6, "Proposed for phase M", B-7 and R-2). The machine's name
// is the registry's, never the operator's typing.
const (
	msgGatewayOld           = "refused: the gateway does not read this yet; upgrade it with portalgun gateway upgrade, then run portalgun push"
	msgUnlistedNeedsAccount = "refused: an unlisted portal needs --account: the machine's wildcard has no account"
)

// formatGap says which program does not read the format a grant needs.
type formatGap int

const (
	gapNone formatGap = iota
	gapGateway
	gapMachine
)

// grantFormat decides the format of one machine's grant: 1 unless the grant
// needs format 2 (needs2), and 2 then, if both the machine (machineReads)
// and the gateway (gatewayReads) read it. Otherwise it names the program
// that does not, the gateway first: it is upgraded before the machine.
// Format 1 is never stopped here: every machine reads it (the registry
// pairs no other), and a gateway's stated formats are advice for it (a
// gateway that cannot read the file refuses the push, and `check` says so).
func grantFormat(needs2 bool, machineReads, gatewayReads []int) (int, formatGap) {
	if !needs2 {
		return grant.Format, gapNone
	}
	switch {
	case !slices.Contains(gatewayReads, grant.NewestFormat):
		return 0, gapGateway
	case !slices.Contains(machineReads, grant.NewestFormat):
		return 0, gapMachine
	}
	return grant.NewestFormat, gapNone
}

// machineReads is the formats a machine reads: those its pairing string
// stated, until a valid report of it is stored; then reported, the format of
// the newest stored valid report, and the one before it (a program reads its
// own format and the one before). reported is 0 when there is no such report.
func machineReads(paired []int, reported int) []int {
	if reported < 1 {
		return paired
	}
	if reported == 1 {
		return []int{1}
	}
	return []int{reported - 1, reported}
}

// needsFormat2 reports whether the grant made from rows, a machine's names,
// needs format 2: its wildcard has no account, or an unlisted portal under
// it has an account other than the wildcard's or was made from a request.
// rows without a wildcard need
// format 1: a fixed name is under the wildcard and only in a grant with it.
func needsFormat2(rows []registry.Name) bool {
	var w *registry.Name
	for i := range rows {
		if rows[i].Kind == registry.KindWildcard {
			w = &rows[i]
		}
	}
	if w == nil {
		return false
	}
	if w.Account == nil {
		return true
	}
	for _, n := range rows {
		if n.Kind == registry.KindFixed && n.Door && n.Account != nil && *n.Account != *w.Account {
			return true
		}
		// An unlisted portal made from a request carries the request's
		// identifier, a field of format 2 (R-3).
		if n.Kind == registry.KindFixed && n.Door && n.RequestID != "" {
			return true
		}
	}
	return false
}

// formatRefusal is the fixed text for gap on machine machine: "refused:
// portal-blue on <machine> does not read this yet: upgrade it, then run portalgun status", or
// msgGatewayOld.
func formatRefusal(gap formatGap, machine string) string {
	switch gap {
	case gapGateway:
		return msgGatewayOld
	case gapMachine:
		return "refused: portal-blue on " + machine + " does not read this yet: upgrade it, then run portalgun status"
	}
	return ""
}

// readers returns the formats machine b reads, from its newest stored valid
// report or its pairing string, and those its gateway red reads, from its
// last accepted push's answer ([1] before the first, and after the gateway's
// host is replaced; `push` may then ask the gateway, askFormats). Only a
// registry failure is an error.
func (r *runner) readers(b registry.Blue, red registry.Red) (machine, gateway []int, err error) {
	reported := 0
	stored, ok, err := r.reg.ReportAt(b.Name, r.now())
	if err != nil {
		return nil, nil, err
	}
	if ok {
		if rep, good := openReport(stored.Envelope, b); good {
			reported = rep.Format
		}
	}
	return machineReads(b.Pair.Formats, reported), red.Formats, nil
}

// formatFor decides the format of machine b's grant made from rows, and
// returns the refusal to give if it needs a format that b or its gateway
// does not read. Only a registry failure is an error.
func (r *runner) formatFor(b registry.Blue, rows []registry.Name) (int, string, error) {
	red, err := r.reg.GetRed(b.Red)
	if err != nil {
		return 0, "", err
	}
	m, g, err := r.readers(b, red)
	if err != nil {
		return 0, "", err
	}
	f, gap := grantFormat(needsFormat2(rows), m, g)
	return f, formatRefusal(gap, b.Name), nil
}

// refuseNewNeed is the check every command that adds a name runs before it
// changes anything: the machine's names with row added (all of them, active
// or not) must make a grant that the machine and its gateway read. It
// returns the refusal, or "".
func (r *runner) refuseNewNeed(machine string, row registry.Name) (string, error) {
	b, err := r.reg.GetBlue(machine)
	if err != nil {
		return "", err
	}
	rows, err := r.reg.ListNames(machine)
	if err != nil {
		return "", err
	}
	rows = append(rows, row)
	_, why, err := r.formatFor(b, rows)
	return why, err
}

// probeFile is what askFormats sends: bytes that are not a pushed file, so
// that every portal-red, of any version, refuses them whole, changes
// nothing, and states in its refusal the formats it reads.
const probeFile = "{}"

// askFormats asks the gateway red which grant formats it reads, by pushing
// probeFile naming expect, and returns the formats its refusal states. It
// is how `push` learns them when a grant needs a format the record of red
// does not show (a host replaced, or upgraded since its last push): without
// it no push needing that format would ever be sent, so none would ever be
// accepted to record them. An answer that is not a refusal of the probe is
// none (ok false): no gateway can accept it.
//
// Trusting the stated formats is safe: they decide only whether a grant
// that needs format 2 is written, and red is sent every grant whatever it
// states. A gateway that understates them gets the refusal it would have
// got; one that overstates them gets a grant it cannot read, which it
// leaves out of what it passes on, as it could leave out any grant: the
// push's answer names it and `push` reports it. Nothing is signed, and the
// gateway holds what it held.
func (r *runner) askFormats(red registry.Red, expect string) ([]int, bool) {
	file := []byte(probeFile)
	reply, err := r.env.Transport.Push(r.ctx, red.Destination, expect, file)
	if err != nil {
		return nil, false
	}
	a, err := push.ParseAnswer(reply)
	if err != nil || a.Format != push.Format || a.File != push.FileHash(file) || a.Result != push.Refused {
		return nil, false
	}
	return a.Formats, true
}

// warnRollback prints, on standard error, one fixed line for each machine
// of red whose grant needs format 2: a portal-red put back to a version
// that reads format 1 alone would leave that grant out and close the
// machine's tunnel. Only a registry failure is an error.
func (r *runner) warnRollback(redName string) error {
	blues, err := r.reg.ListBlues(redName)
	if err != nil {
		return err
	}
	for _, b := range blues {
		act, err := r.reg.ActiveNames(b.Name)
		if err != nil {
			return err
		}
		if needsFormat2(act) {
			r.warn("portalgun: machine " + b.Name + " has a grant in format 2: " +
				"an older portal-red cannot read it, and installing one closes that machine's tunnel")
		}
	}
	return nil
}
