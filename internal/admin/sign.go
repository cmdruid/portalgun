package admin

import (
	"errors"
	"fmt"
	"slices"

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
		push.ReasonExpired, push.ReasonFuture, push.ReasonOlder, push.ReasonLifetime:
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
// are what the transport returned, and grants is the number of grants in
// file. A transport error is unreachable. A reply that is not an answer,
// is about another file, is in a format this program does not read, or
// names a grant that is not in the file is no answer.
func judge(file, reply []byte, perr error, grants int) verdict {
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
		for _, l := range a.LeftOut {
			if l.Index < 0 || l.Index >= grants {
				return noAnswer
			}
		}
		return verdict{Outcome: registry.OutcomeAccepted, Reply: a}
	}
	return noAnswer
}

func hasFormat(list []int, f int) bool { return slices.Contains(list, f) }

// signAndPush signs the tunnel statement and the grants of one red portal,
// pushes them and records what came of it, printing one result line (SPEC
// §9). It returns the exit status: 0 accepted, 1 refused or failed before
// anything was pushed, 3 the change is kept but the push did not go through.
func (r *runner) signAndPush(redName string) int {
	red, err := r.reg.GetRed(redName)
	if err != nil {
		return r.regErr(err)
	}
	signer, err := loadSigner(r.dir, r.reg)
	if err != nil {
		return r.fail(err.Error())
	}
	if !hasFormat(red.Formats, grant.Format) {
		return r.fail("red does not read the grant format this program writes; nothing was signed")
	}
	allBlues, err := r.reg.ListBlues(redName)
	if err != nil {
		return r.regErr(err)
	}
	var blues []registry.Blue
	for _, b := range allBlues {
		if !hasFormat(b.Pair.Formats, grant.Format) {
			r.say("portal %s does not read the grant format this program writes; its grant was not signed", b.Name)
			continue
		}
		blues = append(blues, b)
	}
	now := r.now()
	serials, err := r.reg.Allocate(now, 1+len(blues))
	if err != nil {
		if errors.Is(err, registry.ErrClockBehind) {
			return r.fail("the clock is earlier than the newest signing time on record; nothing was signed. " +
				"If the record is wrong, `portalgun push --reset-clock` resets it")
		}
		return r.regErr(err)
	}
	lifetime, err := r.reg.GrantLifetime()
	if err != nil {
		return r.regErr(err)
	}
	expires := now + lifetime
	tunnel := "tunnel." + red.Zone

	stmt := grant.Statement{
		Format: grant.Format, Tunnel: tunnel, TunnelKey: red.TunnelKey,
		Serial: serials[0], Signed: now, Expires: expires,
	}
	stmtPayload, err := stmt.Marshal()
	if err != nil {
		return r.fail("the tunnel statement cannot be written")
	}
	stmtEnv, err := signed.Seal(signed.Statement, stmtPayload, signer)
	if err != nil {
		return r.fail("signing failed")
	}
	envs := make([][]byte, 0, len(blues))
	pushed := make([]registry.PushedGrant, 0, len(blues))
	for i, b := range blues {
		act, err := r.reg.ActiveNames(b.Name)
		if err != nil {
			return r.regErr(err)
		}
		entries := make([]grant.Entry, 0, len(act))
		for _, n := range act {
			e := grant.Entry{
				Kind: grant.KindStatic, Name: n.Name, Mode: n.Mode,
				Port: n.Port, Generation: n.Generation,
			}
			if n.Account != nil {
				a := *n.Account
				e.Account = &a
			}
			entries = append(entries, e)
		}
		g := grant.Grant{
			Format: grant.Format, OldestFormat: grant.OldestFormat,
			Portal: b.Name, PortalKey: b.Pair.PortalKey, Tunnel: tunnel,
			Serial: serials[1+i], Signed: now, Expires: expires, Entries: entries,
		}
		payload, err := g.Marshal()
		if err != nil {
			return r.fail("a grant cannot be written")
		}
		env, err := signed.Seal(signed.Grant, payload, signer)
		if err != nil {
			return r.fail("signing failed")
		}
		envs = append(envs, env)
		pushed = append(pushed, registry.PushedGrant{
			Blue: b.Name, Held: grant.Held{Serial: g.Serial, Hash: grant.Hash(payload)},
			Signed: now, Expires: expires,
		})
	}
	file, err := grant.MarshalPushed(stmtEnv, envs)
	if err != nil {
		return r.fail("the file to push is too large")
	}

	// Recorded before the push goes out: a grant red took but did not
	// acknowledge is still known as issued.
	issued := make([]registry.IssuedGrant, len(pushed))
	for i, p := range pushed {
		issued[i] = registry.IssuedGrant{
			Blue:   p.Blue,
			Issued: registry.Issued{Held: p.Held, Signed: p.Signed, Expires: p.Expires},
		}
	}
	stmtIssued := registry.Issued{
		Held:   grant.Held{Serial: stmt.Serial, Hash: grant.Hash(stmtPayload)},
		Signed: now, Expires: expires,
	}
	if err := r.reg.RecordIssued(redName, now, stmtIssued, issued); err != nil {
		return r.fail("what was signed could not be recorded; nothing was pushed")
	}

	reply, perr := r.env.Transport.Push(r.ctx, red.Destination, file)
	v := judge(file, reply, perr, len(blues))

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
		return r.regErr(err)
	}
	if v.Outcome == registry.OutcomeAccepted {
		r.say("red %s: accepted", red.Name)
		for _, l := range lefts {
			r.say("red %s: portal %s was left out by red: %s", red.Name, l.Blue, l.Reason)
		}
		return exitOK
	}
	cause := map[registry.Outcome]string{
		registry.OutcomeRefused:     "red refused the file: " + v.Detail,
		registry.OutcomeUnreachable: "red could not be reached",
		registry.OutcomeNoAnswer:    "red gave no usable answer",
	}[v.Outcome]
	r.say("red %s: pending (%s)", red.Name, cause)
	r.say("the change is kept; `portalgun push` sends it later")
	return exitPending
}

// describe is for messages that name a push outcome; kept for list output.
func describe(p registry.Push) string {
	if !p.Attempted {
		return "never"
	}
	return fmt.Sprintf("%s %s", p.Outcome, rfc3339(p.At))
}
