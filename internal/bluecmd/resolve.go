package bluecmd

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/names"
)

// portalMiss is the one refusal for an argument that does not select
// exactly one portal: it says neither which of the two it was nor what was
// typed, so that it tells an account nothing about portals it may not see
// (phase L, L-22).
const portalMiss = "no single portal of this account matches that: give the full name as `portal-blue portals` prints it, or a start of it, or the name of its socket or its port, that only one portal has"

// maxPortalArgument is the longest argument that can match a portal: a
// name is at most 253 bytes.
const maxPortalArgument = 253

// resolvePortal selects the portal an argument means among list, the
// portals the service's answer gave this caller and no others (L-22). An
// exact full name wins. Otherwise the three short forms together must
// select exactly one: a prefix of the portal's name, the end of the path of
// the socket it leads to (after a "/"), or the port it leads to. With fullOnly only the
// exact full name counts. It returns the portal's full name and whether a
// short form was used; ok is false for none and for more than one alike.
// It is a pure function.
func resolvePortal(arg string, list []control.Name, fullOnly bool) (full string, short, ok bool) {
	if arg == "" || len(arg) > maxPortalArgument {
		return "", false, false
	}
	for _, e := range list {
		if e.Name == arg {
			return e.Name, false, true
		}
	}
	if fullOnly {
		return "", false, false
	}
	var found []string
	for _, e := range list {
		if strings.HasPrefix(e.Name, arg) ||
			(e.Socket != "" && strings.HasSuffix(e.Socket, "/"+arg)) ||
			(e.Port > 0 && strconv.Itoa(e.Port) == arg) {
			found = append(found, e.Name)
		}
	}
	if len(found) != 1 {
		return "", false, false
	}
	return found[0], true, true
}

// portalArgument resolves the <portal> an operator typed against the
// service's answer to `portals` for this caller. When a short form was
// used it prints the full name on standard error before anything is done.
// On a miss it prints the one fixed refusal. The returned code is -1 when
// the name is fit to use.
func portalArgument(ctx context.Context, socket, arg string, fullOnly bool, stderr io.Writer) (names.Name, int) {
	list, code := fetchPortals(ctx, socket, stderr)
	if code >= 0 {
		return names.Name{}, code
	}
	full, short, ok := resolvePortal(arg, list.Names, fullOnly)
	if !ok {
		return names.Name{}, fail(stderr, portalMiss)
	}
	n, err := names.Parse(full)
	if err != nil || n.String() != full {
		return names.Name{}, fail(stderr, "the service's answer is not in the accepted form")
	}
	if short {
		fmt.Fprintf(stderr, "%s: the portal is %s\n", programName, full)
	}
	return n, -1
}
