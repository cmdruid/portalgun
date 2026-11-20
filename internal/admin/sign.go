package admin

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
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

// judge decides what a push came to. file is what was sent, holding grants
// grants, reply and perr are what the transport returned, and stmt the hash
// of the file's statement. A transport error is unreachable. A reply that
// is not an answer (push.ParseAnswer: an answer of another format
// number, as a red of another version gives, is none), is about another
// file, accepts it while saying red holds another statement than the
// file's, or names a grant that is not in the file, is no answer.
func judge(file, reply []byte, perr error, grants int, stmt string) verdict {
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
		if a.Held != stmt {
			return noAnswer
		}
		for _, l := range a.LeftOut {
			if l.Index < 0 || l.Index >= grants {
				return noAnswer
			}
		}
		return verdict{Outcome: registry.OutcomeAccepted, Reply: a}
	}
	return noAnswer
}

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
// left out; and whether the file was sent to the gateway at all.
type pushResult struct {
	code int
	left map[string]bool
	sent bool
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
	actives := make([][]registry.Name, len(blues))
	creds := make([][]registry.Credential, len(blues))
	for i, b := range blues {
		act, err := r.reg.ActiveNames(b.Name)
		if err != nil {
			return fail(r.regErr(err))
		}
		cs, err := r.reg.Credentials(b.Name)
		if err != nil {
			return fail(r.regErr(err))
		}
		actives[i], creds[i] = act, cs
	}
	signer, err := r.loadSigner()
	if err != nil {
		return fail(r.fail(err.Error()))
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
		p, why := planGrantKnown(b, actives[i], creds[i], tunnel, serial, now, expires, r.knownAuthority())
		if why != "" {
			return fail(r.fail(why))
		}
		plans[i] = p
		for _, l := range p.late {
			fmt.Fprintf(r.env.Stderr, "machine %s: link %s of %s is not listed: it expires more than seven days after this signing, as happens after the clock was set back, "+
				"and it has no sessions on the machine while it is out; it is listed again by itself once a signing falls within seven days of its expiry, "+
				"or end it with portalgun link revoke %s %s\n", b.Name, l.id, l.portal, l.portal, l.id)
		}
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
	file, why := pushedFile(stmtEnv, envs)
	if why != "" {
		return fail(r.fail(why))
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
	// From here on the file may have reached the gateway.
	fail = func(code int) pushResult { return pushResult{code: code, sent: true} }
	v := judge(file, reply, perr, len(envs), stmtHash)
	if again, ok, err := r.heldIsOurs(redName, expect, v); err != nil {
		return fail(r.regErr(err))
	} else if ok {
		reply, perr = r.env.Transport.Push(r.ctx, red.Destination, again, file)
		v = judge(file, reply, perr, len(envs), stmtHash)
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
		return pushResult{code: exitOK, left: left, sent: true}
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

// The refusals of a pushed file that cannot be built (SPEC §6, "Proposed
// for phase O", O-11).
const (
	msgPushedTooLarge = "refused: the gateway's machines hold too many keys and links for one pushed file; end some keys or links first; nothing was pushed"
	msgPushedUnbuilt  = "the file to push cannot be written; nothing was pushed"
)

// pushedFile builds the file pushed to a gateway from the statement's
// envelope and its machines' grants' envelopes, or returns the fixed
// refusal: msgPushedTooLarge when it would be larger than grant.MaxPushed.
// It is pure.
func pushedFile(stmtEnv []byte, envs [][]byte) ([]byte, string) {
	file, err := grant.MarshalPushed(stmtEnv, envs)
	switch {
	case errors.Is(err, grant.ErrSize):
		return nil, msgPushedTooLarge
	case err != nil:
		return nil, msgPushedUnbuilt
	}
	return file, ""
}

// grantEntries turns a machine's active names into the entries of its grant,
// and returns the wildcard's label too: static and fixed names and wildcard
// portals in ascending order of the entry's name. Only active names are in a
// grant, and the wildcard is one of them only once verified. A wildcard
// portal "*.<label>.<zone>" is the entry "<label>.<zone>" of kind
// grant.KindWildcard (SPEC §6, "Proposed for phase P", P-C4): open, its
// destination, and issuer as its Issuer, the account its certificate is
// issued under ("" for the machine's first). It is pure.
func grantEntries(act []registry.Name, issuer string) (entries []grant.Entry, wildcard string) {
	entries = make([]grant.Entry, 0, len(act))
	for _, n := range act {
		switch n.Kind {
		case registry.KindWildcard:
			wildcard = registry.WildcardLabel(n.Name)
		case registry.KindWildPortal:
			entries = append(entries, grant.Entry{Kind: grant.KindWildcard, Name: strings.TrimPrefix(n.Name, "*."),
				Access: grant.AccessOpen, Port: n.Port, Socket: n.Socket, Issuer: issuer})
		case registry.KindStatic, registry.KindFixed:
			kind := grant.KindStatic
			if n.Kind == registry.KindFixed {
				kind = grant.KindFixed
			}
			e := grant.Entry{Kind: kind, Name: n.Name, Access: n.Access, Port: n.Port, Socket: n.Socket, Unlisted: n.Unlisted}
			if n.Route != nil {
				e.Route = &grant.Route{Path: n.Route.Path, Methods: slices.Clone(n.Route.Methods), MaxBody: n.Route.MaxBody}
			}
			entries = append(entries, e)
		}
	}
	slices.SortFunc(entries, func(a, b grant.Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, wildcard
}

// grantAuthorities is a grant's Authorities for machine b (SPEC §6,
// "Proposed for phase P", D-12.4): the hosts of the account addresses the
// registry holds for it, its first account's and, after `machine
// issuer-account`, its second's; each lower case, without a port, and only
// when it is a host of the build's table of known authorities
// (known: registry.KnownAuthorityHost in every program): the machine's pairing string supplies its
// account addresses, and must not choose what the relay of stage (iii)
// dials (stage (ii) review, finding 8). Strictly ascending, one for each
// host, so at most grant.MaxAuthorities. It is pure.
func grantAuthorities(b registry.Blue, known func(string) bool) []string {
	accounts := []string{b.Pair.Account}
	if b.OwnAuthority() {
		accounts = append(accounts, b.WildcardAccount)
	}
	var out []string
	for _, a := range accounts {
		u, err := url.Parse(a)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		n, err := names.Parse(host)
		if err != nil || n.String() != host {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		if !known(host) {
			continue
		}
		out = append(out, host)
	}
	slices.Sort(out)
	return slices.Compact(out)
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
