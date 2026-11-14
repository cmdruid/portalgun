package blue

import (
	"net/http"
	"slices"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/names"
)

// A program's request (SPEC §6, "Proposed for phase K"): on a name that
// takes keys, a request-target of "/", a live key of the name, the route's
// path byte for byte and an optional query. The key is looked up by its
// hash within the name; what the client sent is judged as it sent it
// (r.RequestURI), never in its decoded form.

// headerKey carries the key's identifier to the service (SPEC §6, K-29);
// the payload goes in headerPayload, as a link's does.
const headerKey = "X-Portalgun-Key"

// Blue's own answers to a program's request: one fixed refusal, 404, for
// every request without a live key or outside the key's route (SPEC §6,
// K-32: the same answer whatever was wrong); and the two only a holder of a
// live key can reach.
const (
	bodyNotFoundKey = bodyNotFound
	bodyLength      = "length required\n"
	bodyTooLarge    = "content too large\n"
)

// The rules of blue's answers to a program's request, as the fixed words
// its log names them by. The log never holds the path, the query or the
// key.
const (
	ruleNoKey       = "no live key"
	ruleKeyRoute    = "request outside the key's route"
	ruleKeyLength   = "body length not declared"
	ruleKeyTooLarge = "body larger than the route allows"
)

// keyRequest is a request that came with a live key of its name: the key,
// and what of its request-target is forwarded: the route's path and the raw
// query, as the client sent it.
type keyRequest struct {
	key      key.Key
	path     string
	rawQuery string
}

// keyEntryOf is the key.Entry of an entry e of g that takes keys: its key
// generation, its account (grant.Grant.Owner: a static entry's own, the
// wildcard's for a fixed name), its mode and its destination's kind. A key
// made under another lives no longer (SPEC §6, K-6: a change of the mode,
// of the destination's kind or of the account ends the name's keys; K-7: a
// change of the port, of the socket's name or of the route does not).
func keyEntryOf(g *grant.Grant, e *grant.Entry) key.Entry {
	x := key.Entry{Generation: e.KeyGeneration, Mode: string(e.Mode), Dest: key.DestPort}
	if e.Socket != "" {
		x.Dest = key.DestSocket
	}
	if a := g.Owner(e); a != nil {
		x.Account, x.UID = a.Name, a.UID
	}
	return x
}

// keyRoute is the rule for a request that came with a live key (SPEC §6,
// K-27, K-32, K-35, K-37): its path (as key.Target gave it, undecoded) must
// be the route's, byte for byte; its method one of the route's; it may ask
// for no upgrade; else 404, the same refusal as no key. Then its body's
// length must be declared (411) and at most the route's largest (413). It
// returns 0 for a request that passes, or the status and the rule's word. It
// is a pure function.
func keyRoute(route *grant.Route, path, method string, upgrade bool, contentLength int64) (int, string) {
	switch {
	case route == nil || path != route.Path || !slices.Contains(route.Methods, method) || upgrade:
		return http.StatusNotFound, ruleKeyRoute
	case contentLength < 0:
		return http.StatusLengthRequired, ruleKeyLength
	case contentLength > route.MaxBody:
		return http.StatusRequestEntityTooLarge, ruleKeyTooLarge
	}
	return 0, ""
}

// asksUpgrade reports whether a request asks for an upgrade of any kind:
// an Upgrade header, or a Connection header that names "upgrade". (CONNECT,
// the extended CONNECT of HTTP/2 included, is refused before, by
// requestShape.)
func asksUpgrade(h http.Header) bool {
	_, ok := h["Upgrade"]
	return ok || hasToken(h["Connection"], "upgrade")
}

// keyed applies the key rules to a request on a name that takes keys, d
// being where the request was routed. A request whose request-target holds
// no live key of the name is not handled (false): the caller refuses it on
// a key name and judges it by the rules for links on a name with both ways
// in. A request with a live key is handled (true): refused here, before a
// byte of its body is read or a 100 Continue sent, if keyRoute refuses it
// (and then nil), or returned to be forwarded.
func (h *handler) keyed(w http.ResponseWriter, r *http.Request, name names.Name, d dest) (*keyRequest, bool) {
	candidate, path, rawQuery, ok := key.Target(r.RequestURI)
	if !ok {
		return nil, false
	}
	hash, ok := key.HashOf(candidate)
	if !ok {
		return nil, false
	}
	k, ok := h.p.checkKey(name, hash, d.keys, h.p.timeNow())
	if !ok {
		return nil, false
	}
	var route *grant.Route
	if d.e != nil {
		route = d.e.Route
	}
	if code, rule := keyRoute(route, path, r.Method, asksUpgrade(r.Header), r.ContentLength); code != 0 {
		body := bodyNotFoundKey
		switch code {
		case http.StatusLengthRequired:
			body = bodyLength
		case http.StatusRequestEntityTooLarge:
			body = bodyTooLarge
		}
		h.refuseKey(w, r, name, code, body, rule)
		return nil, true
	}
	return &keyRequest{key: k, path: route.Path, rawQuery: rawQuery}, true
}

// refuseKey writes one of blue's answers to a request on a name that takes
// keys: the fixed answer, which asks the client not to send the address on
// (SPEC §6, K-30), whatever the request held; every 404 of a key name is
// the same, byte for byte (K-32).
func (h *handler) refuseKey(w http.ResponseWriter, r *http.Request, name names.Name, code int, body, rule string) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	h.fwd.refuse(w, r, name, code, body, rule)
}
