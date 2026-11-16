package bluecmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/names"
)

// The lines of `map` and `unmap` (SPEC §5, §8 "Standing rules").
const (
	// mapWarning is the standing warning that `open` gives too (SPEC
	// §5): a random name is always open.
	mapWarning     = "Warning: a service that trusts local callers is now exposed to the whole internet."
	mapNotAllowed  = "this account may not do that: only the wildcard's account maps its random names, and root and the service's own account may only unmap them"
	mapNotRandom   = "that name is not a random name of this portal"
	mapOutside     = "that port is outside the block of ports granted for the random names"
	mapOtherName   = "another name of this machine already leads to that port"
	mapPortNotMine = "only the wildcard's account, when its service takes connections on that port, can map a random name to it: the socket that takes blue's own connection to 127.0.0.1 on that port must be the account's"
	mapNotSaved    = "the service could not save the mapping, so none was made"
	unmapNotSaved  = "the mapping has ended, but the service could not save that: it would come back if the service restarted, and the service has raised its alarm"
)

// mapRefusal is the line `map` or `unmap` prints for a refusal.
func mapRefusal(reason string, unmap bool) string {
	switch reason {
	case control.ReasonNotAllowed:
		return mapNotAllowed
	case control.ReasonNotRandomName:
		return mapNotRandom
	case control.ReasonPortOutsideBlock:
		return mapOutside
	case control.ReasonPortOtherName:
		return mapOtherName
	case control.ReasonPortNotYours:
		return mapPortNotMine
	case control.ReasonNotSaved:
		if unmap {
			return unmapNotSaved
		}
		return mapNotSaved
	}
	return "the service refused: " + clean(reason)
}

// cmdMap is `portal-blue map <random-name> <port>`, which serves a random
// name of the machine's wildcard on a port of this account's service.
func cmdMap(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("map")
	socket := fl.String("control", DefaultSocket, "")
	pos, err := parseInterleaved(fl, args)
	if err != nil || len(pos) != 2 {
		return usageOf(stderr, "map")
	}
	port, ok := parsePort(pos[1])
	if !ok {
		return usageOf(stderr, "map")
	}
	n, err := names.Parse(pos[0])
	if err != nil {
		return fail(stderr, "the name is not a valid name")
	}
	out, code := callLink(ctx, *socket, control.MapRequest(n, port), stderr)
	if code >= 0 {
		return code
	}
	if _, err := control.ParseMapped(out); err != nil {
		return mapFailed(out, false, stderr)
	}
	fmt.Fprintf(stdout, "mapped %s to port %d\n", n.String(), port)
	fmt.Fprintln(stderr, mapWarning)
	return exitOK
}

// cmdUnmap is `portal-blue unmap <random-name>`, which stops serving it.
func cmdUnmap(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("unmap")
	socket := fl.String("control", DefaultSocket, "")
	pos, err := parseInterleaved(fl, args)
	if err != nil || len(pos) != 1 {
		return usageOf(stderr, "unmap")
	}
	n, err := names.Parse(pos[0])
	if err != nil {
		return fail(stderr, "the name is not a valid name")
	}
	out, code := callLink(ctx, *socket, control.UnmapRequest(n), stderr)
	if code >= 0 {
		return code
	}
	if _, err := control.ParseUnmapped(out); err != nil {
		return mapFailed(out, true, stderr)
	}
	fmt.Fprintf(stdout, "unmapped %s\n", n.String())
	return exitOK
}

// mapFailed prints the line for an answer that is not the one wanted: a
// refusal's sentence, or that the answer is not in the accepted form.
func mapFailed(out []byte, unmap bool, stderr io.Writer) int {
	if r, err := control.ParseRefusal(out); err == nil {
		return fail(stderr, mapRefusal(r.Refused, unmap))
	}
	return fail(stderr, "the service's answer is not in the accepted form")
}

// mapAnswer maps a random name as the caller the kernel named.
func mapAnswer(b *blue.Blue, c control.Caller, r control.Request) []byte {
	if err := b.Map(c.UID, r.Name, r.Port); err != nil {
		return mapRefusalFor(err)
	}
	return answer((&control.Mapped{Mapped: true}).Marshal())
}

// unmapAnswer ends a random name's mapping as the caller the kernel named.
func unmapAnswer(b *blue.Blue, c control.Caller, r control.Request) []byte {
	if err := b.Unmap(c.UID, r.Name); err != nil {
		return mapRefusalFor(err)
	}
	return answer((&control.Unmapped{Unmapped: true}).Marshal())
}

// mapRefusalFor is the refusal that an error of blue's Map and Unmap maps
// to; an error it does not know gets no answer.
func mapRefusalFor(err error) []byte {
	switch {
	case errors.Is(err, blue.ErrMapNotAllowed):
		return refusal(control.ReasonNotAllowed)
	case errors.Is(err, blue.ErrNotRandomName):
		return refusal(control.ReasonNotRandomName)
	case errors.Is(err, blue.ErrPortOutsideBlock):
		return refusal(control.ReasonPortOutsideBlock)
	case errors.Is(err, blue.ErrPortOtherName):
		return refusal(control.ReasonPortOtherName)
	case errors.Is(err, blue.ErrPortNotYours):
		return refusal(control.ReasonPortNotYours)
	case errors.Is(err, blue.ErrMapNotSaved):
		return refusal(control.ReasonNotSaved)
	}
	return nil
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
