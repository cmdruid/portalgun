package bluecmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// The lines of `register` (SPEC §6, "A name's account").
const (
	registerPending   = "the admin must approve this request before the name is served; it lapses in seven days unless approved or withdrawn first"
	cancelNotSaved    = "the service could not save the withdrawal, so the request is still pending"
	registerNotSaved  = "the service could not save the request, so none was made"
	registerPortNotMe = "only the account whose service is listening on that port, alone, can ask for a name for it: the service must take connections to 127.0.0.1 on that port, and no other account may listen on that port, on any address"
)

// registerRefusal is the line `register` prints for a refusal.
func registerRefusal(reason string, cancel bool) string {
	switch reason {
	case control.ReasonNotAllowed:
		return "this account may not ask for a name: root, nobody, the service's own account and an account without exactly one entry in the account file cannot"
	case control.ReasonPortNotYours:
		return registerPortNotMe
	case control.ReasonPortNotAllowed:
		return "the port must be from 1024 to 65535: a privileged port cannot be asked for"
	case control.ReasonNameNotAllowed:
		return "that name cannot be asked for: it must be one label directly under this portal's zone, or for the wildcard's account one label under the wildcard, not reserved, and not a name the portal already has"
	case control.ReasonNameAskedFor:
		return "that name has already been asked for, and the request is pending"
	case control.ReasonTooManyRequests:
		return "too many requests are pending: at most four for an account and sixteen in all"
	case control.ReasonNoSuchRequest:
		return "this account has no pending request for that name"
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

// cmdRegister is `portal-blue register <name> --port <port> --mode
// <open|link>`, which asks the service for a name for a service this
// account runs, and `portal-blue register --cancel <name>`, which withdraws
// that request. --port and --mode must both be given to ask, and neither
// to withdraw.
func cmdRegister(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("register")
	socket := fl.String("socket", DefaultSocket, "")
	portFlag := fl.String("port", "", "")
	modeFlag := fl.String("mode", "", "")
	cancel := fl.Bool("cancel", false, "")
	pos, err := parseInterleaved(fl, args)
	if err != nil || len(pos) != 1 {
		return usage(stderr)
	}
	given := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { given[f.Name] = true })
	port := 0
	if *cancel {
		if given["port"] || given["mode"] {
			return usage(stderr)
		}
	} else {
		var ok bool
		if port, ok = parsePort(*portFlag); !ok || (*modeFlag != control.ModeOpen && *modeFlag != control.ModeLink) {
			return usage(stderr)
		}
	}
	n, err := names.Parse(pos[0])
	if err != nil {
		return fail(stderr, "the name is not a valid name")
	}
	request := control.RegisterCancelRequest(n)
	if !*cancel {
		request = control.RegisterRequest(n, port, *modeFlag)
	}
	out, code := callLink(ctx, *socket, request, stderr)
	if code >= 0 {
		return code
	}
	if *cancel {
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
