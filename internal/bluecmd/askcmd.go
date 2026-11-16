package bluecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// The lines of `ask` (SPEC §6, "A name's account").
const (
	registerPending   = "the admin must approve this request before the portal is served; it lapses in seven days unless approved or withdrawn first"
	cancelNotSaved    = "the service could not save the withdrawal, so the request is still pending"
	registerNotSaved  = "the service could not save the request, so none was made"
	registerPortNotMe = "only the account whose service takes connections on that port can ask for a portal for it: the socket that takes blue's own connection to 127.0.0.1 on that port must be the account's"
)

// The fixed refusals of `ask` that are not the service's (phase L, L-21).
const (
	askNotThisWay    = "that is not asked for this way yet: ask the admin to open it"
	askTooManyLabels = "--name and --cancel take one label, or two for a portal under the wildcard"
	askRestart       = "the service does not say its zone, so it is an older version: restart portal-blue (systemctl restart portal-blue) and ask again"
	askNotValid      = "that is not a valid portal"
)

// registerRefusal is the line `ask` prints for a refusal.
func registerRefusal(reason string, cancel bool) string {
	switch reason {
	case control.ReasonNotAllowed:
		return "this account may not ask for a portal: root, nobody, the service's own account and an account without exactly one entry in the account file cannot"
	case control.ReasonPortNotYours:
		return registerPortNotMe
	case control.ReasonPortNotAllowed:
		return "the port must be from 1024 to 65535: a privileged port cannot be asked for"
	case control.ReasonNameNotAllowed:
		return "that portal cannot be asked for: it must be one label directly under this machine's zone, or for the wildcard's account one label under the wildcard, not reserved, and not a portal the machine already has"
	case control.ReasonNameAskedFor:
		return "that portal has already been asked for, and the request is pending"
	case control.ReasonTooManyRequests:
		return "too many requests are pending: at most four for an account and sixteen in all"
	case control.ReasonNoSuchRequest:
		return "this account has no pending request for that portal"
	case control.ReasonNotSaved:
		if cancel {
			return cancelNotSaved
		}
		return registerNotSaved
	}
	return "the service refused: " + clean(reason)
}

// parsePort reads a port from 1 to 65535 written in digits only, without a
// leading zero.
func parsePort(s string) (int, bool) {
	n, ok := parseCount(s)
	if !ok || n > 65535 {
		return 0, false
	}
	return int(n), true
}

// askLabels says whether arg is one label or two labels joined by a dot,
// none empty: what `ask` takes for a portal (the zone is the service's).
// It does not judge the labels themselves.
func askLabels(arg string) bool {
	parts := strings.Split(arg, ".")
	if len(parts) > 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
	}
	return true
}

// askPortal is the portal that `ask` asks for: arg, one or two labels, and
// the zone. ok is false if the whole is not a valid name in its one
// spelling. It is a pure function.
func askPortal(arg, zone string) (names.Name, bool) {
	if !askLabels(arg) || zone == "" {
		return names.Name{}, false
	}
	full := arg + "." + zone
	n, err := names.Parse(full)
	if err != nil || n.String() != full {
		return names.Name{}, false
	}
	return n, true
}

// cmdAsk is `portal-blue ask --name <label> --to port:<n> --access
// public|link`, which asks the service for a portal for a service this
// account runs, and `portal-blue ask --cancel <label>`, which withdraws
// that request. The label is one, or two for a portal under the wildcard;
// the zone is the service's. --to and --access must both be given with
// --name, and neither with --cancel.
func cmdAsk(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("ask")
	socket := fl.String("control", DefaultSocket, "")
	nameFlag := fl.String("name", "", "")
	toFlag := fl.String("to", "", "")
	accessFlag := fl.String("access", "", "")
	cancelFlag := fl.String("cancel", "", "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return usageOf(stderr, "ask")
	}
	given := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { given[f.Name] = true })
	cancel := given["cancel"]
	port, mode, label := 0, "", *nameFlag
	if cancel {
		if given["name"] || given["to"] || given["access"] {
			return usageOf(stderr, "ask")
		}
		label = *cancelFlag
	} else {
		if !given["name"] || !given["to"] || !given["access"] {
			return usageOf(stderr, "ask")
		}
		if strings.HasPrefix(*toFlag, "socket:") {
			return fail(stderr, askNotThisWay)
		}
		rest, isPort := strings.CutPrefix(*toFlag, "port:")
		var ok bool
		if port, ok = parsePort(rest); !isPort || !ok {
			return usageOf(stderr, "ask")
		}
		if mode, ok = accessMode(*accessFlag); !ok {
			return usageOf(stderr, "ask")
		}
		if mode != control.ModeOpen && mode != control.ModeLink {
			return fail(stderr, askNotThisWay)
		}
	}
	if label == "" {
		return usageOf(stderr, "ask")
	}
	if !askLabels(label) {
		return fail(stderr, askTooManyLabels)
	}
	list, code := fetchPortals(ctx, *socket, stderr)
	if code >= 0 {
		return code
	}
	if list.Zone == "" {
		return fail(stderr, askRestart)
	}
	n, ok := askPortal(label, list.Zone)
	if !ok {
		return fail(stderr, askNotValid)
	}
	request := control.RegisterCancelRequest(n)
	if !cancel {
		request = control.RegisterRequest(n, port, mode)
	}
	out, code := callLink(ctx, *socket, request, stderr)
	if code >= 0 {
		return code
	}
	if cancel {
		if _, err := control.ParseCancelled(out); err != nil {
			return answerFailed(out, true, stderr)
		}
		fmt.Fprintf(stdout, "request for %s withdrawn\n", n.String())
		return exitOK
	}
	r, err := control.ParseRegistered(out)
	if err != nil {
		return answerFailed(out, false, stderr)
	}
	fmt.Fprintf(stdout, "requested %s: %s\n", n.String(), r.Registered)
	fmt.Fprintln(stderr, registerPending)
	return exitOK
}

// answerFailed prints the line for an answer that is not the one wanted: a
// refusal's sentence, or that the answer is not in the accepted form.
func answerFailed(out []byte, cancel bool, stderr io.Writer) int {
	if r, err := control.ParseRefusal(out); err == nil {
		return fail(stderr, registerRefusal(r.Refused, cancel))
	}
	return fail(stderr, "the service's answer is not in the accepted form")
}

// registerAnswer asks blue for a name as the caller the kernel named, and
// answers with the request's identifier or the refusal blue's error maps
// to.
func registerAnswer(b *blue.Blue, c control.Caller, r control.Request) []byte {
	id, err := b.Register(c.UID, r.Name, r.Port, grant.Mode(r.Mode))
	if err != nil {
		return requestRefusalFor(err)
	}
	return answer((&control.Registered{Registered: id}).Marshal())
}

// cancelAnswer withdraws a request as the caller the kernel named.
func cancelAnswer(b *blue.Blue, c control.Caller, r control.Request) []byte {
	if err := b.CancelRequest(c.UID, r.Name); err != nil {
		return requestRefusalFor(err)
	}
	return answer((&control.Cancelled{Cancelled: true}).Marshal())
}

// requestRefusalFor is the refusal that an error of blue's register and
// register-cancel maps to; an error it does not know gets no answer.
func requestRefusalFor(err error) []byte {
	switch {
	case errors.Is(err, blue.ErrRequestNotAllowed):
		return refusal(control.ReasonNotAllowed)
	case errors.Is(err, blue.ErrRequestMode):
		return refusal(control.ReasonNotUnderstood)
	case errors.Is(err, blue.ErrRequestName):
		return refusal(control.ReasonNameNotAllowed)
	case errors.Is(err, blue.ErrRequestPort):
		return refusal(control.ReasonPortNotAllowed)
	case errors.Is(err, blue.ErrPortNotYours):
		return refusal(control.ReasonPortNotYours)
	case errors.Is(err, blue.ErrNameAskedFor):
		return refusal(control.ReasonNameAskedFor)
	case errors.Is(err, blue.ErrTooManyRequests):
		return refusal(control.ReasonTooManyRequests)
	case errors.Is(err, blue.ErrRequestNotSaved):
		return refusal(control.ReasonNotSaved)
	case errors.Is(err, blue.ErrNoSuchRequest):
		return refusal(control.ReasonNoSuchRequest)
	}
	return nil
}
