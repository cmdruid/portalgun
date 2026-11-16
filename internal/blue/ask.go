package blue

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
	pending "github.com/cmdruid/portalgun/internal/request"
)

// The errors Ask adds to those of Register. Their texts are fixed and hold
// nothing a caller sent.
var (
	// ErrRequestUnlistedPublic: an unlisted portal was asked for with open
	// (public) access.
	ErrRequestUnlistedPublic = errors.New("blue: an unlisted portal cannot have public access")
	// ErrRequestRoute: a mode with key access and no route, a route with a
	// mode without key access, or a route that is not valid.
	ErrRequestRoute = errors.New("blue: the route is missing, not wanted, or not valid")
	// ErrRequestNoWildcard: an unlisted portal was asked for, and the grant
	// last accepted has no wildcard to make it under.
	ErrRequestNoWildcard = errors.New("blue: the machine has no wildcard for an unlisted portal")
	// ErrRequestSocket: the socket's name is not valid, or a port was given
	// with it.
	ErrRequestSocket = errors.New("blue: that socket cannot be asked for")
	// ErrSocketNotNamed: the socket is not named after the asker's account
	// (grant.SocketNamedAfter), or is named after a longer account's name
	// as well (socketNamedFor).
	ErrSocketNotNamed = errors.New("blue: the socket is not named after your account")
	// ErrSocketNotYours: the asker's process does not serve the socket, or
	// blue could not tell (socketYours).
	ErrSocketNotYours = errors.New("blue: the socket is not yours")
)

// AskSpec is what an account asks for (SPEC §6, "Proposed for phase M"):
// a name, or none for an unlisted portal (the zero Name); exactly one of a
// port on 127.0.0.1 and a socket of blue's directory; a mode, any of the
// four; and, exactly when the mode has key access, a route.
type AskSpec struct {
	Name   names.Name
	Port   int
	Socket string
	Mode   grant.Mode
	Route  *grant.Route
}

// Ask records a request by the account numbered caller (as the kernel
// reported it) for what spec says, and returns its identifier (SPEC §6,
// "Proposed for phase M"). The request is saved before it is returned; one
// that cannot be saved was not made (ErrRequestNotSaved). Refused, in this
// order:
//
//  1. a caller that may not ask (as Register; ErrRequestNotAllowed), or a
//     mode that is none of the four (ErrRequestMode);
//  2. an unlisted portal with open access (ErrRequestUnlistedPublic);
//  3. a route missing for a mode with key access, present for one without,
//     or not valid (grant.CheckRoute; ErrRequestRoute);
//  4. a name that may not be asked for (requestable, as Register;
//     ErrRequestName), a chosen name whose first label has an unlisted
//     portal's shape among them, held or not;
//  5. an unlisted portal while the grant last accepted has no wildcard
//     (ErrRequestNoWildcard);
//  6. a port outside 1024 to 65535 (ErrRequestPort), or a socket name that
//     is not valid or given with a port (ErrRequestSocket);
//  7. a socket not named after the caller's account, or named after a
//     longer account's name of the account file as well (socketNamedFor;
//     ErrSocketNotNamed), judged before any connection is made;
//  8. a destination the caller does not serve: a port as Register judges it
//     (portYours; ErrPortNotYours), a socket by socketYours
//     (ErrSocketNotYours), both with no lock held;
//  9. a name with a pending request, or a destination the caller already
//     has a pending request for (ErrNameAskedFor);
//  10. a caller with four pending requests, or a machine with sixteen
//     (ErrTooManyRequests).
//
// Steps 4 and 5 are judged again, under the lock that judges grants, after
// step 8 and before the request is made. A report follows at once.
func (b *Blue) Ask(caller uint32, spec AskSpec) (string, error) {
	return b.impl.ask(caller, spec, false)
}

// CancelRequestByID withdraws the pending request whose identifier is id:
// the caller's own, or anyone's if the caller is root or blue's own
// account. Every miss, no such identifier or another account's request, is
// ErrNoSuchRequest. A withdrawal that cannot be saved does not happen
// (ErrRequestNotSaved). A report follows at once.
func (b *Blue) CancelRequestByID(caller uint32, id string) error {
	return b.impl.cancelRequestByID(caller, id)
}

// The reasons ask logs for its own refusals; fixed words.
const (
	askReasonUnlistedPublic = "unlisted public"
	askReasonRoute          = "route not allowed"
	askReasonNoWildcard     = "no wildcard"
	askReasonSocket         = "socket not allowed"
	askReasonSocketNamed    = "socket not named after the account"
)

// ask is Ask, and Register when legacy is set: then the mode must be open or
// link, the name must be given, and the request is made by the request
// store's Add, which keeps Register's old rules (one destination may be
// asked for under several names).
func (p *portal) ask(caller uint32, spec AskSpec, legacy bool) (string, error) {
	// What is logged of the spec: the name (parsed), the port, and the
	// socket only when it is a valid name; never the route.
	sock := ""
	if grant.ValidSocketName(spec.Socket) {
		sock = spec.Socket
	}
	refuse := func(reason string, err error) (string, error) {
		p.log.Warn("request refused", "uid", caller, "name", spec.Name.String(), "port", spec.Port, "socket", sock, "reason", reason)
		return "", err
	}
	unlisted := spec.Name.IsZero() && !legacy
	// The account file and the destination are read, and the connection
	// made, with no lock held: the acceptance of grants and the making of
	// links take judge too, and need not wait for them. What judge protects,
	// the grant's names and its wildcard, is looked at under it, before the
	// destination so that the refusals keep their order, and again after it.
	// The account file is read once: the asker and the other accounts'
	// names (socketNamedFor) are judged from the same reading. A file that
	// cannot be read holds no account, and the asker is refused.
	passwd := p.accountFile()
	acct, ok := p.asker(passwd, caller)
	nameRefusal := func() (string, error, bool) {
		p.judge.Lock()
		defer p.judge.Unlock()
		switch {
		case !unlisted && !requestable(spec.Name, p.cfg.TunnelName, p.accepted, acct):
			return "name not allowed", ErrRequestName, true
		case unlisted && (p.accepted == nil || p.accepted.Wildcard == ""):
			return askReasonNoWildcard, ErrRequestNoWildcard, true
		}
		return "", nil, false
	}
	if !ok {
		return refuse("not allowed", ErrRequestNotAllowed)
	}
	if !spec.Mode.Known() || (legacy && spec.Mode != grant.ModeOpen && spec.Mode != grant.ModeLink) {
		return refuse("mode not allowed", ErrRequestMode)
	}
	if unlisted && spec.Mode == grant.ModeOpen {
		return refuse(askReasonUnlistedPublic, ErrRequestUnlistedPublic)
	}
	if !legacy && grant.CheckRoute(spec.Mode, spec.Route) != nil {
		return refuse(askReasonRoute, ErrRequestRoute)
	}
	if reason, err, refused := nameRefusal(); refused {
		return refuse(reason, err)
	}
	onSocket := spec.Socket != "" && !legacy
	switch {
	case onSocket && (spec.Port != 0 || !grant.ValidSocketName(spec.Socket)):
		return refuse(askReasonSocket, ErrRequestSocket)
	case !onSocket && (spec.Port < pending.MinPort || spec.Port > pending.MaxPort):
		return refuse("port not allowed", ErrRequestPort)
	case onSocket && !socketNamedFor(acct.Name, spec.Socket, accountNames(passwd)):
		return refuse(askReasonSocketNamed, ErrSocketNotNamed)
	}
	if onSocket {
		if ok, reason := p.socketYours(spec.Socket, caller); !ok {
			return refuse(reason, ErrSocketNotYours)
		}
	} else if ok, reason := p.portYours(spec.Port, caller); !ok {
		return refuse(reason, ErrPortNotYours)
	}
	p.judge.Lock()
	defer p.judge.Unlock()
	switch {
	case !unlisted && !requestable(spec.Name, p.cfg.TunnelName, p.accepted, acct):
		return refuse("name not allowed", ErrRequestName)
	case unlisted && (p.accepted == nil || p.accepted.Wildcard == ""):
		return refuse(askReasonNoWildcard, ErrRequestNoWildcard)
	}
	now := p.timeNow()
	p.rmu.Lock()
	next := p.requests.Clone()
	var q grant.Request
	var err error
	if legacy {
		q, err = next.Add(acct, spec.Name, spec.Port, spec.Mode, now, p.random())
	} else {
		q, err = next.AddSpec(acct, pending.Spec{Name: spec.Name, Port: spec.Port, Socket: spec.Socket, Mode: spec.Mode, Route: spec.Route}, now, p.random())
	}
	if err == nil {
		err = p.saveRequestsLocked(next)
	}
	if err == nil {
		p.requests = next
	}
	p.rmu.Unlock()
	if err != nil {
		reason, rerr := askStoreRefusal(err)
		return refuse(reason, rerr)
	}
	p.log.Info("request made", "request", q.ID, "name", q.Name, "port", q.Port, "socket", q.Socket, "mode", string(q.Mode),
		"account", q.Account.Name, "uid", q.Account.UID)
	p.nudgeReport()
	return q.ID, nil
}

// socketNamedFor is the rule of the socket an account may ask for (SPEC
// §6, "Proposed for phase M", R-10): named after the asker
// (grant.SocketNamedAfter: the asker's name, or it, "-" and more), and not
// named after any account of accounts whose name is longer than the
// asker's. Account names may hold "-", so without the second part account
// www could ask for www-data, the natural socket of an account www-data,
// and serve it first; www-data could then never have a portal on its own
// name. It is a pure function.
func socketNamedFor(asker, socket string, accounts []string) bool {
	if !grant.SocketNamedAfter(socket, asker) {
		return false
	}
	for _, n := range accounts {
		if len(n) > len(asker) && grant.SocketNamedAfter(socket, n) {
			return false
		}
	}
	return true
}

// accountNames returns the name of every entry of the account file passwd:
// the first field of each line that has one.
func accountNames(passwd []byte) []string {
	var out []string
	for line := range strings.SplitSeq(string(passwd), "\n") {
		if name, _, ok := strings.Cut(line, ":"); ok && name != "" {
			out = append(out, name)
		}
	}
	return out
}

// askStoreRefusal is the reason and error of a refusal by the request store.
// The store's own checks of what was asked repeat ask's, which come first;
// each is mapped to the refusal ask gives for it all the same. It is a pure
// function.
func askStoreRefusal(err error) (string, error) {
	switch {
	case errors.Is(err, pending.ErrNameAsked):
		return "name already asked for", ErrNameAskedFor
	case errors.Is(err, pending.ErrAccountFull), errors.Is(err, pending.ErrFull):
		return "too many requests", ErrTooManyRequests
	case errors.Is(err, pending.ErrRandom):
		return "no random bytes", ErrRequestNotSaved
	case errors.Is(err, errRequestsNotSaved), errors.Is(err, pending.ErrTime):
		return "could not be saved", ErrRequestNotSaved
	case errors.Is(err, pending.ErrMode):
		return "mode not allowed", ErrRequestMode
	case errors.Is(err, pending.ErrUnlistedOpen):
		return askReasonUnlistedPublic, ErrRequestUnlistedPublic
	case errors.Is(err, pending.ErrRoute):
		return askReasonRoute, ErrRequestRoute
	case errors.Is(err, pending.ErrNameNotAllowed), errors.Is(err, pending.ErrName):
		return "name not allowed", ErrRequestName
	case errors.Is(err, pending.ErrDestination), errors.Is(err, pending.ErrSocket):
		return askReasonSocket, ErrRequestSocket
	case errors.Is(err, pending.ErrPort):
		return "port not allowed", ErrRequestPort
	case errors.Is(err, pending.ErrSocketAccount):
		return askReasonSocketNamed, ErrSocketNotNamed
	}
	// ErrAccount: the asker was checked first; nothing else is left.
	return "not allowed", ErrRequestNotAllowed
}

// socketYours is the rule of who may ask for a name for a socket (SPEC §6,
// "Proposed for phase M"): the very check blue makes before it forwards a
// connection to a socket (socketDialer.open, with the dialer the forwarder
// is given, p.socketDialer), with the asker as the socket's owner. The
// directory of sockets passed at its last look; the file of the socket's
// name, looked at without following a link, is a socket of the asker's, in
// the directory's group, of the right mode and with no special bit; the
// connection opens in time; and the kernel shows it accepted, in time, by a
// process of the asker's, root's never. Nothing is sent on the connection,
// which is closed. It returns true, or false and the precise reason, for
// blue's own log; the asker is told only ErrSocketNotYours. The caller holds
// no lock.
//
// The wait is measured on blue's clock (Config.Clock), by its measured
// time, which a clock set does not move: the wall time would let a clock
// set during the wait lengthen or end it.
func (p *portal) socketYours(name string, asker uint32) (bool, string) {
	c, why := p.socketDialer(p.measuredNow, machineAfter).open(context.Background(), name, asker, true)
	if c == nil {
		return false, why
	}
	c.Close()
	return true, ""
}

// measuredNow is blue's clock's measured time (Config.Clock's Elapsed) as a
// time: fit only to measure how long passed between two of its readings.
func (p *portal) measuredNow() time.Time {
	return time.Unix(0, 0).Add(p.clock.Elapsed())
}

func (p *portal) cancelRequestByID(caller uint32, id string) error {
	privileged := caller == 0 || caller == p.selfUID()
	p.rmu.Lock()
	next := p.requests.Clone()
	q, err := next.CancelByID(id, caller, privileged)
	found := err == nil
	if found {
		err = p.saveRequestsLocked(next)
		if err == nil {
			p.requests = next
		}
	}
	p.rmu.Unlock()
	// The identifier the caller sent is not logged: only one found is.
	if !found {
		p.log.Warn("request not withdrawn", "uid", caller, "reason", "no such request")
		return ErrNoSuchRequest
	}
	if err != nil {
		p.log.Warn("request not withdrawn", "uid", caller, "request", q.ID, "reason", "could not be saved")
		return ErrRequestNotSaved
	}
	p.log.Info("request withdrawn", "request", q.ID, "name", q.Name, "uid", caller)
	p.nudgeReport()
	return nil
}
