package bluecmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/cmdruid/portalgun/internal/control"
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

// callService sends request and returns the answer, or, when the call
// failed and its line is printed, the exit code (otherwise -1).
func callService(ctx context.Context, socket string, request []byte, stderr io.Writer) ([]byte, int) {
	ctx, cancel := context.WithTimeout(ctx, namesTimeout)
	defer cancel()
	out, err := control.Call(ctx, socket, request)
	if err != nil {
		if errors.Is(err, control.ErrNoService) {
			return nil, fail(stderr, "the service is not running, or its control socket cannot be reached")
		}
		return nil, fail(stderr, "the service did not answer")
	}
	return out, -1
}

// fetchPortals asks the service for its portals and returns the answer, or
// the exit code after printing the fixed line for what went wrong.
func fetchPortals(ctx context.Context, socket string, stderr io.Writer) (*control.Names, int) {
	out, code := callService(ctx, socket, control.NamesRequest(), stderr)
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
// portals the caller may be told of.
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
	fmt.Fprintln(tw, "PORTAL\tACCESS\tDESTINATION\tSERVED\tCERTIFICATE\tKIND")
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
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", clean(e.Name), accessWord(e.Mode), port, served, cert, kind)
	}
	_ = tw.Flush()
}

func when(sec int64) string {
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}
