package admin

import (
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/registry"
)

// portalDest is a portal as resolvePortal sees it: its name and its
// destination, a port (Port above 0) or a socket's path, or neither for a
// machine's wildcard.
type portalDest struct {
	Name   string
	Port   int
	Socket string
}

// resolvePortal chooses the portal that arg names among all, in this order
// (SPEC §6, "Proposed for phase N", N-34): (1) a name that is exactly arg;
// (2) when arg is all digits, the one portal that leads to that port; (3) the
// one portal whose socket's path is arg or ends in "/" and arg; (4) when
// prefix is true, the one portal whose name begins with arg. The first step
// that matches exactly one portal wins; a step that matches more than one
// refuses, and none at all refuses. short is false only for step 1. The
// refusals are fixed texts that repeat nothing. It is pure.
func resolvePortal(arg string, all []portalDest, prefix bool) (name string, short bool, why string) {
	steps := []func(p portalDest) bool{
		func(p portalDest) bool { return p.Name == arg },
	}
	if port, err := strconv.Atoi(arg); err == nil && strconv.Itoa(port) == arg && port > 0 {
		steps = append(steps, func(p portalDest) bool { return p.Port == port })
	}
	if arg != "" {
		steps = append(steps, func(p portalDest) bool {
			return p.Socket != "" && (p.Socket == arg || strings.HasSuffix(p.Socket, "/"+arg))
		})
		if prefix {
			steps = append(steps, func(p portalDest) bool { return strings.HasPrefix(p.Name, arg) })
		}
	}
	for i, match := range steps {
		var found []string
		for _, p := range all {
			if match(p) {
				found = append(found, p.Name)
			}
		}
		switch len(found) {
		case 0:
			continue
		case 1:
			return found[0], i > 0, ""
		}
		return "", false, msgManyMatch
	}
	return "", false, msgNoMatch
}

// portalNamed is the portal a command's argument names, by resolvePortal.
// When a short form was used it says the full name on standard error before
// the command acts. On a refusal it returns the exit status and false.
func (r *runner) portalNamed(arg string, prefix bool) (registry.Name, int, bool) {
	all, err := r.reg.ListNames("")
	if err != nil {
		return registry.Name{}, r.regErr(err), false
	}
	dests := make([]portalDest, len(all))
	for i, n := range all {
		dests[i] = portalDest{Name: n.Name}
		// A machine's wildcard has no destination; a wildcard portal
		// (KindWildPortal) has one, and is found by it as any portal is.
		switch {
		case n.Kind == registry.KindWildcard:
		case n.Dest.Kind == registry.DestSocket:
			dests[i].Socket = n.Socket
		default:
			dests[i].Port = n.Port
		}
	}
	full, short, why := resolvePortal(arg, dests, prefix)
	if why != "" {
		return registry.Name{}, r.fail(why), false
	}
	if short {
		r.warn("portal " + full)
	}
	n, err := r.reg.GetName(full)
	if err != nil {
		return registry.Name{}, r.regErr(err), false
	}
	return n, exitOK, true
}
