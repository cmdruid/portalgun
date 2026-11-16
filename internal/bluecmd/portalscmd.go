package bluecmd

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	pending "github.com/cmdruid/portalgun/internal/request"
)

// The words an operator reads and types for an access (phase L, L-7 and
// the table of words). Inside grants and control messages the values stay
// as they are; only parsing and printing translate.
const (
	accessPublic  = "public"
	accessLink    = "link"
	accessKey     = "key"
	accessLinkKey = "link+key"
)

// accessWord is the word that prints a control message's mode: open is
// public, link,key is link+key. A mode that is none of the four is printed
// as it came, with control characters removed.
func accessWord(mode string) string {
	switch mode {
	case control.ModeOpen:
		return accessPublic
	case control.ModeLink:
		return accessLink
	case control.ModeKey:
		return accessKey
	case control.ModeLinkKey:
		return accessLinkKey
	}
	return clean(mode)
}

// accessMode is the control message's mode for the word an operator typed;
// ok is false for any other word, `open` and `link,key` among them.
func accessMode(word string) (string, bool) {
	switch word {
	case accessPublic:
		return control.ModeOpen, true
	case accessLink:
		return control.ModeLink, true
	case accessKey:
		return control.ModeKey, true
	case accessLinkKey:
		return control.ModeLinkKey, true
	}
	return "", false
}

// fetchPortals asks the service for its portals and returns the answer, or
// the exit code after printing the fixed line for what went wrong.
func fetchPortals(ctx context.Context, socket string, stderr io.Writer) (*control.Names, int) {
	out, code := callLink(ctx, socket, control.NamesRequest(), stderr)
	if code >= 0 {
		return nil, code
	}
	n, err := control.ParseNames(out)
	if err != nil {
		if r, rerr := control.ParseRefusal(out); rerr == nil {
			return nil, fail(stderr, "the service refused: "+clean(r.Refused))
		}
		return nil, fail(stderr, "the service's answer is not in the accepted form")
	}
	return n, -1
}

// cmdPortals is `portal-blue portals`: the tunnel, the grant and the
// portals the caller may be told of, then the caller's own pending
// requests, if any.
func cmdPortals(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("portals")
	socket := fl.String("control", DefaultSocket, "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return usageOf(stderr, "portals")
	}
	n, code := fetchPortals(ctx, *socket, stderr)
	if code >= 0 {
		return code
	}
	printPortals(stdout, n)
	// An older daemon does not know the request and refuses it as not
	// understood: then there is nothing to show after the portals.
	out, code := callLink(ctx, *socket, control.PendingListRequest(), stderr)
	if code >= 0 {
		return code
	}
	p, err := control.ParsePending(out)
	if err != nil {
		if r, rerr := control.ParseRefusal(out); rerr == nil && r.Refused == control.ReasonNotUnderstood {
			return exitOK
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	printRequests(stdout, p)
	return exitOK
}

func printPortals(w io.Writer, n *control.Names) {
	fmt.Fprintf(w, "tunnel  %s\n", clean(n.Tunnel))
	if g := n.Grant; g != nil {
		fmt.Fprintf(w, "grant   serial %d, signed %s, expires %s\n", g.Serial, when(g.Signed), when(g.Expires))
	} else {
		fmt.Fprintln(w, "grant   none")
	}
	if len(n.Names) == 0 {
		fmt.Fprintln(w, "no portals")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PORTAL\tACCESS\tDESTINATION\tSERVED\tCERTIFICATE\tKIND\tREQUEST")
	for _, e := range n.Names {
		port := "-"
		if e.Port > 0 {
			port = strconv.Itoa(e.Port)
		}
		if e.Socket != "" {
			port = "socket " + clean(e.Socket)
		}
		served := "no"
		if e.Served {
			served = "yes"
		}
		cert := clean(e.Certificate)
		if e.Certificate == control.CertificateValid {
			cert += " until " + when(e.Expires)
		}
		// An older daemon's answer has no such field: the kind is "-".
		kind := "-"
		if e.Unlisted {
			kind = "unlisted"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", clean(e.Name), accessWord(e.Mode), port, served, cert, kind, idDigits(e.Request))
	}
	_ = tw.Flush()
}

// printRequests prints the caller's pending requests after the portals:
// nothing when there are none.
func printRequests(w io.Writer, p *control.Pending) {
	if len(p.Requests) == 0 {
		return
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "requests")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "REQUEST\tPORTAL\tDESTINATION\tACCESS\tROUTE\tLAPSES")
	for _, q := range p.Requests {
		name := "unlisted"
		if q.Name != "" {
			name = clean(q.Name)
		}
		dest := "port " + strconv.Itoa(q.Port)
		if q.Socket != "" {
			dest = "socket " + clean(q.Socket)
		}
		route := "-"
		if q.Route != nil {
			route = clean(strings.Join(q.Route.Methods, ",")) + " " + clean(q.Route.Path)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", idDigits(q.ID), name, dest, accessWord(q.Mode), route, when(q.Expires))
	}
	_ = tw.Flush()
}

// idDigits is the first 8 digits of a request's identifier, or "-" when
// there is none (an older daemon's answer).
func idDigits(id string) string {
	if id == "" {
		return "-"
	}
	if len(id) > 8 {
		id = id[:8]
	}
	return clean(id)
}

// pendingAnswer is the pending answer for the requests the caller may see:
// ascending by name, each lapsing a lapse after it was made.
func pendingAnswer(qs []grant.Request) *control.Pending {
	out := &control.Pending{Requests: []control.PendingInfo{}}
	for _, q := range qs {
		out.Requests = append(out.Requests, control.PendingInfo{
			Name: q.Name, ID: q.ID, Port: q.Port, Socket: q.Socket, Mode: string(q.Mode), Route: q.Route,
			Expires: q.Made + int64(pending.Lapse/time.Second),
		})
	}
	sort.Slice(out.Requests, func(i, j int) bool {
		a, b := out.Requests[i], out.Requests[j]
		return a.Name < b.Name || (a.Name == b.Name && a.ID < b.ID)
	})
	return out
}

func when(sec int64) string {
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}
