package admin

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
)

// leftOut is one grant that red left out of what it passes on.
type leftOut struct {
	Blue   string
	Reason string
}

// verdict is what a push came to, judged from red's reply.
type verdict struct {
	Outcome registry.Outcome
	// Detail is a fixed text from this program's own lists, never red's.
	Detail string
	// Reply is red's parsed answer, for Accepted and Refused.
	Reply *push.Answer
}

// fileReason returns reason if it is on push's fixed list of reasons for a
// refused file, and "other" if it is not.
func fileReason(reason string) string {
	switch reason {
	case push.ReasonSize, push.ReasonSpelling, push.ReasonFormat,
		push.ReasonStatement, push.ReasonState, push.ReasonBusy,
		push.ReasonExpired, push.ReasonFuture, push.ReasonOlder, push.ReasonLifetime,
		push.ReasonHeldDiffers:
		return reason
	}
	return "other"
}

// grantReason is fileReason for the list of reasons for one grant.
func grantReason(reason string) string {
	switch reason {
	case push.GrantSignature, push.GrantForm, push.GrantTunnel,
		push.GrantPortalKey, push.GrantNameHeld, push.GrantOtherPush, push.GrantOther:
		return reason
	}
	return push.GrantOther
}

// judge decides what a push came to. file is what was sent, reply and perr
// are what the transport returned, formats holds the format each grant in
// file was written in, in the file's order, and stmt the hash of its
// statement. A transport error is unreachable. A reply that is not an
// answer, is about another file, is in a format this program does not read,
// accepts the file while stating formats that leave out the format the file
// was written in, accepts it while saying red holds another statement than
// the file's, names a grant that is not in the file, or passes on a grant
// written in a format it says it does not read, is no answer.
func judge(file, reply []byte, perr error, formats []int, stmt string) verdict {
	if perr != nil {
		return verdict{Outcome: registry.OutcomeUnreachable, Detail: "unreachable"}
	}
	noAnswer := verdict{Outcome: registry.OutcomeNoAnswer, Detail: "no answer"}
	a, err := push.ParseAnswer(reply)
	if err != nil || a.File != push.FileHash(file) || a.Format != push.Format {
		return noAnswer
	}
	switch a.Result {
	case push.Refused:
		return verdict{Outcome: registry.OutcomeRefused, Detail: fileReason(a.Reason), Reply: a}
	case push.Accepted:
		// Red cannot have accepted a file in a format it says it does not
		// read, nor passed on a grant in one: the answer contradicts itself.
		// The file is written in grant.Format whatever its grants are, so an
		// old gateway's answer ([1]) to a file of format-1 grants is good.
		if !hasFormat(a.Formats, grant.Format) || a.Held != stmt {
			return noAnswer
		}
		left := make([]bool, len(formats))
		for _, l := range a.LeftOut {
			if l.Index < 0 || l.Index >= len(formats) {
				return noAnswer
			}
			left[l.Index] = true
		}
		for i, f := range formats {
			if !left[i] && !hasFormat(a.Formats, f) {
				return noAnswer
			}
		}
		return verdict{Outcome: registry.OutcomeAccepted, Reply: a}
	}
	return noAnswer
}

func hasFormat(list []int, f int) bool { return slices.Contains(list, f) }

// maxSigningWait is the longest signAndPush waits for its clock to pass the
// newest signing time on record.
const maxSigningWait = 2 * time.Second

// waitPastNewest waits, through Env.Wait and for at most maxSigningWait in
// all, until the clock's second is later than the newest signing time on
// record, so that no two pushes share a signing time (red keeps a grant only
// if it was signed at its statement's time). A clock further behind is not
// waited for: Allocate then refuses it. Only a registry failure is an error.
func (r *runner) waitPastNewest() error {
	sg, err := r.reg.GetSigning()
	if err != nil {
		return err
	}
	target := time.Unix(sg.Newest+1, 0)
	for budget := maxSigningWait; budget > 0; {
		now := r.env.Clock.Now()
		if now.Unix() > sg.Newest {
			return nil
		}
		d := target.Sub(now)
		if d > budget {
			return nil
		}
		if r.waitFor(d) != nil {
			return nil
		}
		budget -= d
	}
	return nil
}

// signAndPush signs the tunnel statement and the grants of one red,
// pushes them and records what came of it, printing one result line (SPEC
// §9). It returns the exit status: 0 accepted, 1 refused or failed before
// anything was pushed, 3 the change is kept but the push did not go through.
//
// The push names the statement it replaces (SPEC §10, "a push says what it
// replaces"): that of the last push red accepted from this registry, or none
// (expectOf).
func (r *runner) signAndPush(redName string) int {
	return r.signAndPushNaming(redName, false)
}

// expectOf is what a push names as the statement it replaces, from the
// record of the last push: the statement of the last push red accepted, or
// push.ExpectNone if it has accepted none since red was recorded.
func expectOf(last registry.Push) string {
	if last.Statement.Hash == "" {
		return push.ExpectNone
	}
	return last.Statement.Hash
}

// signAndPushNaming is signAndPush; with takeOver the push names
// push.ExpectAny, so that red does not compare it with what it holds
// (`push --take-over`). When the push did not go through it ends by saying
// that the change is kept.
func (r *runner) signAndPushNaming(redName string, takeOver bool) int {
	res := r.signPush(redName, takeOver)
	if res.code == exitPending {
		r.say("the change is kept; `portalgun push` sends it later")
	}
	return res.code
}

// pushResult is what signPush came to: the exit status (0 accepted, 1
// refused or failed before anything was pushed, 3 the push did not go
// through), and, for an accepted push, the machines whose grants the gateway
// left out.
type pushResult struct {
	code int
	left map[string]bool
}

// signPush signs the tunnel statement and the grants of one red, pushes
// them and records what came of it, printing its result lines (SPEC §9).
//
// Before anything is signed or recorded, each machine's grant is made and
// measured (planGrant): one that would be larger than its limit, or not
// valid, stops the whole push with nothing signed, recorded or sent (SPEC
// §6, "Proposed for phase N": the admin fails closed). The grants carry the
// serial Allocate then gives, which is the one they were made with: a link
// a grant lists first has that serial as its since.
//
// If red refuses the push "held-differs" and the statement it says it holds
// is one this registry signed for it (IssuedStatements: a push red took
// whose answer was lost), nothing is recorded of that refusal and the same
// file is sent once more naming that statement; what comes back is judged as
// usual. If red still refuses it "held-differs", or holds a statement this
// registry did not sign, or none, the refusal is recorded and the operator
// is told what that looks like and how to take the host over.
func (r *runner) signPush(redName string, takeOver bool) pushResult {
	fail := func(code int) pushResult { return pushResult{code: code} }
	red, err := r.reg.GetRed(redName)
	if err != nil {
		return fail(r.regErr(err))
	}
	expect := push.ExpectAny
	if !takeOver {
		last, err := r.reg.GetPush(redName)
		if err != nil {
			return fail(r.regErr(err))
		}
		expect = expectOf(last)
	}
	blues, err := r.reg.ListBlues(redName)
	if err != nil {
		return fail(r.regErr(err))
	}
	// Each grant's format, decided before anything is signed (R-2): a grant
	// that needs a format its machine or the gateway does not read stops the
	// whole push, so that the gateway keeps the file it has and no machine
	// is dropped from it. Format 1 is never stopped: the gateway's formats
	// are its word, and a gateway that cannot read the file refuses it,
	// which is a refused push that `check` reports. A grant that lists a key
	// or a link needs format 2.
	//
	// The gateway's formats are those of its last accepted push. When a
	// grant needs a format they do not show, the gateway is asked once
	// (askFormats) before the push is refused: a host replaced or upgraded
	// since then may read it, and would otherwise never be sent a push that
	// needs it. A grant decided before the asking needs no format 2, so its
	// format does not depend on the answer.
	gateway := red.Formats
	asked := false
	actives := make([][]registry.Name, len(blues))
	creds := make([][]registry.Credential, len(blues))
	formats := make([]int, len(blues))
	before := r.now()
	for i, b := range blues {
		act, err := r.reg.ActiveNames(b.Name)
		if err != nil {
			return fail(r.regErr(err))
		}
		cs, err := r.reg.Credentials(b.Name)
		if err != nil {
			return fail(r.regErr(err))
		}
		machine, _, err := r.readers(b, red)
		if err != nil {
			return fail(r.regErr(err))
		}
		// A credential pruned now is pruned at the signing too, which is no
		// earlier: a grant never needs a newer format than is decided here.
		needs2 := needsFormat2(act) || listsCredentials(act, cs, before)
		f, gap := grantFormat(needs2, machine, gateway)
		if gap == gapGateway && !asked {
			asked = true
			if stated, ok := r.askFormats(red, expect); ok {
				gateway = stated
				f, gap = grantFormat(needs2, machine, gateway)
			}
		}
		if gap != gapNone {
			return fail(r.fail(formatRefusal(gap, b.Name) + "; nothing was signed"))
		}
		actives[i], creds[i], formats[i] = act, cs, f
	}
	signer, err := r.loadSigner()
	if err != nil {
		return fail(r.fail(err.Error()))
	}
	// A name that is not open and has no account of its own may not be in
	// a grant (K-14): a registry migrated from an older schema may hold one.
	for _, b := range blues {
		held, err := r.reg.ListNames(b.Name)
		if err != nil {
			return fail(r.regErr(err))
		}
		for _, n := range held {
			if n.Kind == registry.KindStatic && n.Mode.Protected() && n.Account == nil {
				return fail(r.fail("portal " + n.Name + ": " + strings.TrimPrefix(msgNoAccountSign, "refused: ")))
			}
		}
	}
	if err := r.waitPastNewest(); err != nil {
		return fail(r.regErr(err))
	}
	now := r.now()
	lifetime, err := r.reg.GrantLifetime()
	if err != nil {
		return fail(r.regErr(err))
	}
	expires := now + lifetime
	tunnel := "tunnel." + red.Zone
	// One serial number for the statement and every grant: a serial only
	// has to rise for each machine, and one for each keeps it at the clock.
	// It is the one Allocate gives below: nothing else allocates while this
	// run holds the admin directory's lock.
	sg, err := r.reg.GetSigning()
	if err != nil {
		return fail(r.regErr(err))
	}
	serial := grant.NextSerial(sg.LastSerial, now)
	plans := make([]grantPlan, len(blues))
	for i, b := range blues {
		p, why := planGrant(b, actives[i], creds[i], formats[i], tunnel, serial, now, expires)
		if why != "" {
			return fail(r.fail(why))
		}
		plans[i] = p
	}
	serials, err := r.reg.Allocate(now, 1)
	if err != nil {
		if errors.Is(err, registry.ErrClockBehind) {
			return fail(r.fail("the clock is earlier than the newest signing time on record; nothing was signed. " +
				"If the record is wrong, `portalgun push --reset-clock` resets it"))
		}
		return fail(r.regErr(err))
	}
	if serials[0] != serial {
		return fail(r.fail("a grant cannot be written"))
	}

	stmt := grant.Statement{
		Format: grant.Format, Tunnel: tunnel, TunnelKey: red.TunnelKey,
		Serial: serial, Signed: now, Expires: expires,
	}
	stmtPayload, err := stmt.Marshal()
	if err != nil {
		return fail(r.fail("the tunnel statement cannot be written"))
	}
	stmtEnv, err := signed.Seal(signed.Statement, stmtPayload, signer)
	if err != nil {
		return fail(r.fail("signing failed"))
	}
	envs := make([][]byte, 0, len(blues))
	pushed := make([]registry.PushedGrant, 0, len(blues))
	for i, b := range blues {
		env, err := signed.Seal(signed.Grant, plans[i].payload, signer)
		if err != nil {
			return fail(r.fail("signing failed"))
		}
		envs = append(envs, env)
		pushed = append(pushed, registry.PushedGrant{
			Blue: b.Name, Held: grant.Held{Serial: serial, Hash: grant.Hash(plans[i].payload)},
			Signed: now, Expires: expires,
		})
	}
	file, err := grant.MarshalPushed(stmtEnv, envs)
	if err != nil {
		return fail(r.fail("the file to push is too large"))
	}

	// Recorded before the push goes out: a grant red took but did not
	// acknowledge is still known as issued, the links it lists keep its
	// serial as their since, and what its signing pruned is gone.
	issued := make([]registry.IssuedGrant, len(pushed))
	for i, p := range pushed {
		issued[i] = registry.IssuedGrant{
			Blue:   p.Blue,
			Issued: registry.Issued{Held: p.Held, Signed: p.Signed, Expires: p.Expires},
			Links:  plans[i].links, Pruned: plans[i].pruned,
		}
	}
	stmtIssued := registry.Issued{
		Held:   grant.Held{Serial: stmt.Serial, Hash: grant.Hash(stmtPayload)},
		Signed: now, Expires: expires,
	}
	if err := r.reg.RecordIssued(redName, now, stmtIssued, issued); err != nil {
		return fail(r.fail("what was signed could not be recorded; nothing was pushed"))
	}

	stmtHash := grant.Hash(stmtPayload)
	reply, perr := r.env.Transport.Push(r.ctx, red.Destination, expect, file)
	v := judge(file, reply, perr, formats, stmtHash)
	if again, ok, err := r.heldIsOurs(redName, expect, v); err != nil {
		return fail(r.regErr(err))
	} else if ok {
		reply, perr = r.env.Transport.Push(r.ctx, red.Destination, again, file)
		v = judge(file, reply, perr, formats, stmtHash)
	}

	var acc *registry.Accepted
	var lefts []leftOut
	if v.Outcome == registry.OutcomeAccepted {
		for _, l := range v.Reply.LeftOut {
			reason := grantReason(l.Reason)
			pushed[l.Index].LeftOut = true
			pushed[l.Index].Reason = reason
			lefts = append(lefts, leftOut{Blue: pushed[l.Index].Blue, Reason: reason})
		}
		acc = &registry.Accepted{
			Formats:         v.Reply.Formats,
			Statement:       grant.Held{Serial: stmt.Serial, Hash: grant.Hash(stmtPayload)},
			StatementSigned: now,
			Grants:          pushed,
		}
	}
	if err := r.reg.RecordPush(redName, now, v.Outcome, v.Detail, acc); err != nil {
		return fail(r.regErr(err))
	}
	if v.Outcome == registry.OutcomeAccepted {
		r.say("gateway %s: accepted", red.Name)
		left := map[string]bool{}
		for _, l := range lefts {
			r.say("gateway %s: machine %s was left out by the gateway: %s", red.Name, l.Blue, l.Reason)
			left[l.Blue] = true
		}
		return pushResult{code: exitOK, left: left}
	}
	cause := map[registry.Outcome]string{
		registry.OutcomeRefused:     "the gateway refused the file: " + v.Detail,
		registry.OutcomeUnreachable: "the gateway could not be reached",
		registry.OutcomeNoAnswer:    "the gateway gave no usable answer",
	}[v.Outcome]
	r.say("gateway %s: pending (%s)", red.Name, cause)
	if v.Outcome == registry.OutcomeRefused && v.Detail == push.ReasonHeldDiffers {
		ours, err := r.issuedHere(redName, v.Reply.Held)
		if err != nil {
			return fail(r.regErr(err))
		}
		r.explainHeldDiffers(red.Name, v.Reply.Held, ours)
	}
	return fail(exitPending)
}

// grantEntries turns a machine's active names into the entries of its grant,
// and returns the wildcard's label and account too: static and fixed names
// in ascending order. A static name carries its account. A fixed name carries none, except an unlisted portal
// when own is set: a grant of format 2 carries every unlisted portal's own
// account (B-1, B-2); in one of format 1 each is its wildcard's. Only active
// names are in a grant, and the wildcard is one of them only once verified.
func grantEntries(act []registry.Name, own bool) (entries []grant.Entry, wildcard string, account *grant.Account) {
	entries = make([]grant.Entry, 0, len(act))
	for _, n := range act {
		switch n.Kind {
		case registry.KindWildcard:
			wildcard = registry.WildcardLabel(n.Name)
			if n.Account != nil {
				a := *n.Account
				account = &a
			}
		case registry.KindStatic, registry.KindFixed:
			kind := grant.KindStatic
			if n.Kind == registry.KindFixed {
				kind = grant.KindFixed
			}
			e := grant.Entry{Kind: kind, Name: n.Name, Mode: n.Mode, Port: n.Port, Socket: n.Socket,
				Generation: n.Generation, KeyGeneration: n.KeyGeneration, KeyMaxTTL: n.KeyMaxTTL, Door: n.Door}
			if n.Route != nil {
				e.Route = &grant.Route{Path: n.Route.Path, Methods: slices.Clone(n.Route.Methods), MaxBody: n.Route.MaxBody}
			}
			if n.Account != nil && (n.Kind == registry.KindStatic || own && n.Door) {
				a := *n.Account
				e.Account = &a
			}
			entries = append(entries, e)
		}
	}
	slices.SortFunc(entries, func(a, b grant.Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, wildcard, account
}

// heldIsOurs reports whether a push that named expect and came to v should
// be sent once more, and what it should then name: red refused it
// "held-differs", and the statement red says it holds is one this registry
// signed for it (a push red took whose answer was lost). A registry failure
// is an error.
func (r *runner) heldIsOurs(redName, expect string, v verdict) (string, bool, error) {
	if v.Outcome != registry.OutcomeRefused || v.Detail != push.ReasonHeldDiffers ||
		expect == push.ExpectAny || v.Reply.Held == "" || v.Reply.Held == expect {
		return "", false, nil
	}
	ours, err := r.issuedHere(redName, v.Reply.Held)
	if err != nil || !ours {
		return "", false, err
	}
	return v.Reply.Held, true, nil
}

// issuedHere reports whether hash is that of a statement this registry
// signed for red redName.
func (r *runner) issuedHere(redName, hash string) (bool, error) {
	if hash == "" {
		return false, nil
	}
	issued, err := r.reg.IssuedStatements(redName)
	if err != nil {
		return false, err
	}
	for _, s := range issued {
		if s.Held.Hash == hash {
			return true, nil
		}
	}
	return false, nil
}

// explainHeldDiffers tells the operator, in fixed lines, what a push refused
// "held-differs" means; held is the statement red said it holds, and ours
// whether this registry signed it.
func (r *runner) explainHeldDiffers(redName, held string, ours bool) {
	switch {
	case held == "":
		r.say("gateway %s: the public host holds no statement, where this registry expected the one it last pushed there", redName)
	case ours:
		r.say("gateway %s: the public host holds a statement this registry signed, but not the one it last pushed there", redName)
	default:
		r.say("gateway %s: the public host holds a statement this registry did not sign", redName)
	}
	r.say("this is what a registry restored from a backup looks like, or a public host that was set up again by other means")
	r.say("settle by hand what differs; then `portalgun push --take-over %s` pushes regardless", redName)
}

// describe is for messages that name a push outcome; kept for list output.
func describe(p registry.Push) string {
	if !p.Attempted {
		return "never"
	}
	return fmt.Sprintf("%s %s", p.Outcome, rfc3339(p.At))
}
