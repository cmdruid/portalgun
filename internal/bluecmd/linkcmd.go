package bluecmd

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/cmdruid/portalgun/internal/control"
)

const (
	defaultIdle = 2 * 3600
	maxPayload  = 1024
)

// parseDuration reads a duration written as a whole number and one unit,
// s, m, h or d, in seconds. Not accepted: no unit, two units, a fraction,
// a sign, a space, zero, a leading zero, or more than control.MaxOption
// seconds.
func parseDuration(s string) (int64, bool) {
	if len(s) < 2 {
		return 0, false
	}
	var unit int64
	switch s[len(s)-1] {
	case 's':
		unit = 1
	case 'm':
		unit = 60
	case 'h':
		unit = 3600
	case 'd':
		unit = 86400
	default:
		return 0, false
	}
	n, ok := parseCount(s[:len(s)-1])
	if !ok || n > control.MaxOption/unit {
		return 0, false
	}
	return n * unit, true
}

// parseCount reads a whole number from 1 to control.MaxOption written in
// digits only, without a leading zero.
func parseCount(s string) (int64, bool) {
	if s == "" || len(s) > 10 || s[0] == '0' {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 1 || n > control.MaxOption {
		return 0, false
	}
	return n, true
}

// formatDuration writes seconds in the form parseDuration accepts, with
// the largest unit that divides them exactly.
func formatDuration(sec int64) string {
	switch {
	case sec > 0 && sec%86400 == 0:
		return strconv.FormatInt(sec/86400, 10) + "d"
	case sec > 0 && sec%3600 == 0:
		return strconv.FormatInt(sec/3600, 10) + "h"
	case sec > 0 && sec%60 == 0:
		return strconv.FormatInt(sec/60, 10) + "m"
	}
	return strconv.FormatInt(sec, 10) + "s"
}

// payloadCarried says whether a request's format can carry the payload:
// at most 1024 bytes, each printable ASCII.
func payloadCarried(p string) bool {
	if len(p) > maxPayload {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return false
		}
	}
	return true
}

// linkRefusal is the line a link command prints for a refusal. The one for
// "not allowed" says only that this account may not (SPEC §6), in the same
// words for every link command.
func linkRefusal(reason string) string {
	switch reason {
	case control.ReasonNotAllowed:
		return "this account may not manage links for that portal"
	case control.ReasonNotLinkName:
		return "that portal does not have link access in force"
	case control.ReasonNotSaved:
		return "the service could not save the link, so none was made"
	case control.ReasonOptionsNotAllowed:
		return "the service refused the options: --ttl and --session at most 7d, --uses at most 10, --idle at most --session, --payload at most 1024 bytes of printable ASCII not beginning or ending with a space"
	case control.ReasonTooManyLinks:
		return "the portal has the most links it may have; revoke one first"
	case control.ReasonNoSuchLink:
		return "the portal has no link with that identifier"
	}
	return "the service refused: " + clean(reason)
}

const notSavedInForce = "the revocation is in force now but could not be saved, so a restart of the service would bring the link back"

// callLink sends request and returns the answer, or, when the call failed
// and its line is printed, the exit code (otherwise -1).
func callLink(ctx context.Context, socket string, request []byte, stderr io.Writer) ([]byte, int) {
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

// parseInterleaved parses args with positional arguments allowed before,
// between and after the flags; it returns them.
func parseInterleaved(fl *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fl.Parse(args); err != nil {
			return nil, err
		}
		args = fl.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
		if len(pos) > 3 {
			return nil, errors.New("too many arguments")
		}
	}
}

// readPayload reads the payload of --payload-file: the content of the file
// at path, or of stdin for "-", with one trailing newline removed if
// present, so that `echo text > file` gives "text". At most maxPayload+2
// bytes are read: a payload, its newline and one byte more, enough to know
// that a longer one is too long (it is returned as read, and its check
// refuses it). It reports false if the file cannot be read.
func readPayload(path string, stdin io.Reader) (string, bool) {
	r := stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", false
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxPayload+2))
	if err != nil {
		return "", false
	}
	if len(b) <= maxPayload+1 {
		b = bytes.TrimSuffix(b, []byte("\n"))
	}
	return string(b), true
}

// cmdLink dispatches `portal-blue link new|list|revoke`.
func cmdLink(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		return usageOf(stderr, "link")
	}
	switch args[0] {
	case "new":
		return cmdLinkNew(ctx, args[1:], stdin, stdout, stderr)
	case "list":
		return cmdLinkList(ctx, args[1:], stdout, stderr)
	case "revoke":
		return cmdLinkRevoke(ctx, args[1:], stdout, stderr)
	}
	return usageOf(stderr, "link")
}

// cmdLinkNew is `portal-blue link new <portal>`: it asks the service for a
// link and prints it alone on standard output, and its identifier and
// expiry on standard error. The answer is checked as hostile input: the
// link must be exactly the one form for the name asked for. The payload is
// --payload, or the content of --payload-file (readPayload), never both.
func cmdLinkNew(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fl := newFlags("link new")
	socket := fl.String("control", DefaultSocket, "")
	ttlFlag := fl.String("ttl", "24h", "")
	usesFlag := fl.String("uses", "1", "")
	sessionFlag := fl.String("session", "12h", "")
	idleFlag := fl.String("idle", "", "")
	payload := fl.String("payload", "", "")
	payloadFile := fl.String("payload-file", "", "")
	pos, err := parseWithOne(fl, args)
	if err != nil || len(pos) != 1 {
		return usageOf(stderr, "link")
	}
	given := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if given["payload"] && given["payload-file"] {
		return usageOf(stderr, "link")
	}
	ttl, ok1 := parseDuration(*ttlFlag)
	uses, ok2 := parseCount(*usesFlag)
	session, ok3 := parseDuration(*sessionFlag)
	if !ok1 || !ok2 || !ok3 {
		return usageOf(stderr, "link")
	}
	idle := int64(defaultIdle)
	if session < idle {
		idle = session
	}
	if *idleFlag != "" {
		var ok bool
		if idle, ok = parseDuration(*idleFlag); !ok {
			return usageOf(stderr, "link")
		}
	}
	if given["payload-file"] {
		p, ok := readPayload(*payloadFile, stdin)
		if !ok {
			fmt.Fprintln(stderr, programName+": the payload file cannot be read")
			return exitUsage
		}
		*payload = p
	}
	if !payloadCarried(*payload) {
		fmt.Fprintln(stderr, programName+": the payload must be at most 1024 bytes of printable ASCII")
		return exitUsage
	}
	n, code := portalArgument(ctx, *socket, pos[0], false, stderr)
	if code >= 0 {
		return code
	}
	out, code := callLink(ctx, *socket, control.LinkNewRequest(n, ttl, uses, session, idle, *payload), stderr)
	if code >= 0 {
		return code
	}
	m, err := control.ParseLinkMade(out, n)
	if err != nil {
		if r, rerr := control.ParseRefusal(out); rerr == nil {
			return fail(stderr, linkRefusal(r.Refused))
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	fmt.Fprintln(stdout, m.Link)
	fmt.Fprintf(stderr, "link %s, expires %s\n", m.ID, when(m.Expires))
	return exitOK
}

// cmdLinkList is `portal-blue link list <portal>`: one tab-separated line
// for each link, then one for each session, in the service's order.
func cmdLinkList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("link list")
	socket := fl.String("control", DefaultSocket, "")
	pos, err := parseWithOne(fl, args)
	if err != nil || len(pos) != 1 {
		return usageOf(stderr, "link")
	}
	n, code := portalArgument(ctx, *socket, pos[0], false, stderr)
	if code >= 0 {
		return code
	}
	out, code := callLink(ctx, *socket, control.LinkListRequest(n), stderr)
	if code >= 0 {
		return code
	}
	l, err := control.ParseLinkList(out)
	if err != nil {
		if r, rerr := control.ParseRefusal(out); rerr == nil {
			return fail(stderr, linkRefusal(r.Refused))
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	for _, k := range l.Links {
		fmt.Fprintf(stdout, "link\t%s\texpires %s\tuses-left %d\tsession %s\tidle %s\n",
			k.ID, when(k.Expires), k.UsesLeft, formatDuration(k.Session), formatDuration(k.Idle))
	}
	for _, s := range l.Sessions {
		fmt.Fprintf(stdout, "session\t%s\tlink %s\tmade %s\texpires %s\tlast %s\n",
			s.ID, s.Link, when(s.Made), when(s.Expires), when(s.Last))
	}
	return exitOK
}

// validID says whether s is 32 lower-case hexadecimal digits.
func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// cmdLinkRevoke is `portal-blue link revoke <portal> <id>|--all`.
func cmdLinkRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("link revoke")
	socket := fl.String("control", DefaultSocket, "")
	all := fl.Bool("all", false, "")
	pos, err := parseInterleaved(fl, args)
	if err != nil || len(pos) < 1 || len(pos) > 2 || (len(pos) == 2) == *all {
		return usageOf(stderr, "link")
	}
	if !*all && !validID(pos[1]) {
		return usageOf(stderr, "link")
	}
	n, code := portalArgument(ctx, *socket, pos[0], *all, stderr)
	if code >= 0 {
		return code
	}
	request := control.LinkRevokeAllRequest(n)
	if !*all {
		request = control.LinkRevokeRequest(n, pos[1])
	}
	out, code := callLink(ctx, *socket, request, stderr)
	if code >= 0 {
		return code
	}
	r, err := control.ParseLinkRevoked(out)
	if err != nil {
		if rf, rerr := control.ParseRefusal(out); rerr == nil {
			if rf.Refused == control.ReasonNotSaved {
				return fail(stderr, notSavedInForce)
			}
			return fail(stderr, linkRefusal(rf.Refused))
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	fmt.Fprintf(stdout, "revoked; %d sessions ended\n", r.Sessions)
	if !r.Saved {
		return fail(stderr, notSavedInForce)
	}
	return exitOK
}
