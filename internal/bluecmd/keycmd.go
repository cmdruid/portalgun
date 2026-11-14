package bluecmd

import (
	"context"
	"flag"
	"fmt"
	"io"

	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/names"
)

const keyNotSavedInForce = "the revocation is in force now but could not be saved, so a restart of the service might bring the key back"

// keyRefusal is the line a key command prints for a refusal, in the words
// of linkRefusal: the one for "not allowed" says only that this account
// may not.
func keyRefusal(reason string) string {
	switch reason {
	case control.ReasonNotAllowed:
		return "this account may not manage keys for that name"
	case control.ReasonNotLinkName:
		return "that name is not a key name in force"
	case control.ReasonNotSaved:
		return "the service could not make the key, so none was made"
	case control.ReasonOptionsNotAllowed:
		return "the service refused the options: --ttl at most the longest life the name allows, --payload at most 1024 bytes of printable ASCII not beginning or ending with a space"
	case control.ReasonTooManyKeys:
		return "the name has the most keys it may have; revoke one first"
	case control.ReasonNoSuchKey:
		return "the name has no key with that identifier"
	}
	return "the service refused: " + clean(reason)
}

// keyWhen writes an expiry: "until revoked" for none.
func keyWhen(sec int64) string {
	if sec == 0 {
		return "until revoked"
	}
	return when(sec)
}

// cmdKey dispatches `portal-blue key new|list|revoke`.
func cmdKey(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		return usage(stderr)
	}
	switch args[0] {
	case "new":
		return cmdKeyNew(ctx, args[1:], stdin, stdout, stderr)
	case "list":
		return cmdKeyList(ctx, args[1:], stdout, stderr)
	case "revoke":
		return cmdKeyRevoke(ctx, args[1:], stdout, stderr)
	}
	return usage(stderr)
}

// cmdKeyNew is `portal-blue key new <name>`: it prints the key alone on
// standard output, once, and its identifier, expiry and advice on standard
// error. The answer is checked as hostile input by control.ParseKeyMade.
func cmdKeyNew(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fl := newFlags("key new")
	socket := fl.String("socket", DefaultSocket, "")
	ttlFlag := fl.String("ttl", "", "")
	payload := fl.String("payload", "", "")
	payloadFile := fl.String("payload-file", "", "")
	pos, err := parseWithOne(fl, args)
	if err != nil || len(pos) != 1 {
		return usage(stderr)
	}
	given := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if given["payload"] && given["payload-file"] {
		return usage(stderr)
	}
	var ttl int64
	if given["ttl"] {
		var ok bool
		if ttl, ok = parseDuration(*ttlFlag); !ok || ttl > control.MaxKeyTTL {
			return usage(stderr)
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
	n, err := names.Parse(pos[0])
	if err != nil {
		return fail(stderr, "the name is not a valid name")
	}
	out, code := callLink(ctx, *socket, control.KeyNewRequest(n, ttl, *payload), stderr)
	if code >= 0 {
		return code
	}
	m, err := control.ParseKeyMade(out)
	if err != nil {
		if r, rerr := control.ParseRefusal(out); rerr == nil {
			return fail(stderr, keyRefusal(r.Refused))
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	fmt.Fprintln(stdout, m.Key)
	fmt.Fprintf(stderr, "key %s, expires %s\n", m.ID, keyWhen(m.Expires))
	fmt.Fprintf(stderr, "the address is https://%s/<the key> followed by the route's path that the admin set; keep the key out of logs and out of files others can read\n", n.String())
	fmt.Fprintln(stderr, "the service is told the identifier in X-Portalgun-Key, never the key; the key is not shown again")
	return exitOK
}

// cmdKeyList is `portal-blue key list <name>`: one tab-separated line for
// each key, in the service's order. A key is never shown.
func cmdKeyList(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("key list")
	socket := fl.String("socket", DefaultSocket, "")
	pos, err := parseWithOne(fl, args)
	if err != nil || len(pos) != 1 {
		return usage(stderr)
	}
	n, err := names.Parse(pos[0])
	if err != nil {
		return fail(stderr, "the name is not a valid name")
	}
	out, code := callLink(ctx, *socket, control.KeyListRequest(n), stderr)
	if code >= 0 {
		return code
	}
	l, err := control.ParseKeyList(out)
	if err != nil {
		if r, rerr := control.ParseRefusal(out); rerr == nil {
			return fail(stderr, keyRefusal(r.Refused))
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	for _, k := range l.Keys {
		fmt.Fprintf(stdout, "key\t%s\tmade %s\texpires %s\tpayload %s\n", k.ID, when(k.Made), keyWhen(k.Expires), clean(k.Payload))
	}
	return exitOK
}

// cmdKeyRevoke is `portal-blue key revoke <name> <id>|--all`.
func cmdKeyRevoke(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("key revoke")
	socket := fl.String("socket", DefaultSocket, "")
	all := fl.Bool("all", false, "")
	pos, err := parseInterleaved(fl, args)
	if err != nil || len(pos) < 1 || len(pos) > 2 || (len(pos) == 2) == *all {
		return usage(stderr)
	}
	if !*all && !validID(pos[1]) {
		return usage(stderr)
	}
	n, err := names.Parse(pos[0])
	if err != nil {
		return fail(stderr, "the name is not a valid name")
	}
	request := control.KeyRevokeAllRequest(n)
	if !*all {
		request = control.KeyRevokeRequest(n, pos[1])
	}
	out, code := callLink(ctx, *socket, request, stderr)
	if code >= 0 {
		return code
	}
	r, err := control.ParseKeysRevoked(out)
	if err != nil {
		if rf, rerr := control.ParseRefusal(out); rerr == nil {
			if rf.Refused == control.ReasonNotSaved {
				return fail(stderr, keyNotSavedInForce)
			}
			return fail(stderr, keyRefusal(rf.Refused))
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	if r.Revoked == 1 {
		fmt.Fprintln(stdout, "revoked 1 key")
	} else {
		fmt.Fprintf(stdout, "revoked %d keys\n", r.Revoked)
	}
	if !r.Saved {
		return fail(stderr, keyNotSavedInForce)
	}
	return exitOK
}
