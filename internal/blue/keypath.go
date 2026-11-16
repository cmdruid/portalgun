package blue

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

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
// generation, its account (grant.Grant.Owner: a static entry's own, an
// unlisted portal's own when the grant gives it one, else the wildcard's
// for a fixed name), its mode and its destination's kind. The account is
// compared by name and number only, so an unlisted portal that was the
// wildcard's account's and becomes the same account's own keeps its keys
// (SPEC §6 ("Proposed for phase M")). A key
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

// keyAnswerPolicy is the content policy line added to every answer to a
// key's request on a name with both ways in, the service's and blue's own
// (SPEC §6, "Proposed for phase K"): a browser that ever renders one gives
// it no origin, so that nothing in it runs in the origin of the name's
// sessions, and no page may frame it.
const keyAnswerPolicy = "sandbox; frame-ancestors 'none'"

// keyAnswerHeaders adds to h, the header lines of an answer to a key's
// request on a name with both ways in, one line of keyAnswerPolicy beside
// whatever content policy is there, never in its place (a browser applies
// every policy it is given, so the line can only narrow), and
// X-Content-Type-Options: nosniff. That one is set, not added: a browser
// reads only the first value, so a line of the service's before it would
// undo it, and nosniff is the header's only value.
func keyAnswerHeaders(h http.Header) {
	h.Add("Content-Security-Policy", keyAnswerPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
}

// browserCrossSite is the rule for a key's request on a name with both
// ways in (SPEC §6, "Proposed for phase K"): a request that carries a
// browser's marks of a request another site caused, or of one whose answer
// goes into a frame, is not a program's. That is: Sec-Fetch-Site present and
// not exactly one line that is "none" or "same-origin", byte for byte (as
// link.Judge reads it); or a line of Sec-Fetch-Dest that is "iframe",
// "frame", "embed" or "object", ASCII letters in any case, blanks around it
// ignored. It is a pure function.
func browserCrossSite(h http.Header) bool {
	if site, ok := h["Sec-Fetch-Site"]; ok {
		if len(site) != 1 || (site[0] != "none" && site[0] != "same-origin") {
			return true
		}
	}
	for _, d := range h["Sec-Fetch-Dest"] {
		d = strings.Trim(d, " \t")
		if asciiFold(d, "iframe") || asciiFold(d, "frame") || asciiFold(d, "embed") || asciiFold(d, "object") {
			return true
		}
	}
	return false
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
//
// On a name with both ways in, a request with a browser's cross-site marks
// (browserCrossSite), or with a live key outside its route (keyRoute's 404:
// path, method, upgrade), is not a program's: it is not handled, and so
// judged by the rules for links exactly as a request with an ended key or
// none is; blue's answer to it says nothing of whether a key is live. Only
// a live key on its route reaches 411, 413 and the name's 503.
func (h *handler) keyed(w http.ResponseWriter, r *http.Request, name names.Name, d dest) (*keyRequest, bool) {
	if d.mode.HasLink() && browserCrossSite(r.Header) {
		return nil, false
	}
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
		if code == http.StatusNotFound && d.mode.HasLink() {
			// On a name with both ways in, a live key outside its route is
			// no key: the request is judged by the rules for links exactly
			// as one with an ended key is, so that blue's answer to a
			// request the service never sees does not tell the two apart.
			return nil, false
		}
		if d.mode.HasLink() {
			// On a name with both ways in, blue's own answers carry what
			// they carry on a link name (SPEC §6, K-31: one origin), and
			// those of every answer to a key's request there.
			ownHeaders(w.Header())
			keyAnswerHeaders(w.Header())
		}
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

// The rule of the limit for each name, as its fixed word, and its answer:
// a 503 only a holder of a live key within its route can reach (K-32).
const (
	ruleKeyBusy = "too many key requests for the name"
	bodyKeyBusy = bodyClosing
)

// keyAdmits is the rule of SPEC §6 (K-38) for one request by key on a name
// with inFlight such requests already in flight: it is admitted while fewer
// than max are. It is a pure function.
func keyAdmits(inFlight, max int) bool { return inFlight < max }

// keyAdmission counts the requests by key in flight for each name of a
// machine (SPEC §6, K-38). A name's count is forgotten when it falls to 0,
// so that only names with a request in flight are held.
type keyAdmission struct {
	mu    sync.Mutex
	names map[names.Name]*keySlots
	// noKey keeps, for each name, what the refusals of requests without a
	// live key keep to be logged at most once every busyLogEvery
	// (noKeyRefused).
	noKey nameLogGate
}

// nameLogGate is the per-name log gate: it keeps, for each name, what its
// refusals of one kind keep to be logged at most once every busyLogEvery,
// for at most maxNoKeyNames names at once. Its zero value is ready.
type nameLogGate struct {
	mu    sync.Mutex
	names map[names.Name]*logEvery
}

// logEvery is when a name's refusals were last logged, and how many since.
type logEvery struct {
	logged   time.Time
	unlogged uint64
}

// maxNoKeyNames is the most names whose refusals without a key are kept
// count of at once. A name's count is forgotten once it was logged at least
// busyLogEvery ago and nothing has been left unlogged since, when room is
// needed; while every place holds a name logged within busyLogEvery or with
// refusals not yet logged, the refusals of other names are not logged.
const maxNoKeyNames = 1024

// noKeyRefused says whether a refusal of a request on name without a live
// key is to be logged at now (nameLogGate.due).
func (a *keyAdmission) noKeyRefused(name names.Name, now time.Time) (bool, uint64) {
	return a.noKey.due(name, now)
}

// due says whether a refusal of name is to be logged at now: the first of a
// name, and then one every busyLogEvery, with how many were not logged
// before it.
func (g *nameLogGate) due(name names.Name, now time.Time) (bool, uint64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.names[name]
	if s == nil {
		if g.names == nil {
			g.names = map[names.Name]*logEvery{}
		}
		if len(g.names) >= maxNoKeyNames {
			for n, o := range g.names {
				if o.unlogged == 0 && now.Sub(o.logged) >= busyLogEvery {
					delete(g.names, n)
				}
			}
		}
		if len(g.names) >= maxNoKeyNames {
			return false, 0
		}
		g.names[name] = &logEvery{logged: now}
		return true, 0
	}
	if now.Sub(s.logged) >= busyLogEvery {
		n := s.unlogged
		s.logged, s.unlogged = now, 0
		return true, n
	}
	s.unlogged++
	return false, 0
}

// keySlots is one name's count, and what its refusals keep to be logged at
// most once every busyLogEvery while the name stays full.
type keySlots struct {
	inflight int
	logged   time.Time
	everLog  bool
	unlogged uint64
}

// enter counts one request by key in for name, if keyAdmits, and reports
// whether it did; the caller then calls leave for name when the request is
// over, whichever way it ends.
func (a *keyAdmission) enter(name names.Name, max int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.names[name]
	if s == nil {
		s = &keySlots{}
	}
	if !keyAdmits(s.inflight, max) {
		return false
	}
	if a.names == nil {
		a.names = map[names.Name]*keySlots{}
	}
	s.inflight++
	a.names[name] = s
	return true
}

// leave gives back the place a request by key for name took.
func (a *keyAdmission) leave(name names.Name) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.names[name]
	if s == nil {
		return
	}
	s.inflight--
	if s.inflight <= 0 {
		delete(a.names, name)
	}
}

// inFlight is how many requests by key for name are in flight.
func (a *keyAdmission) inFlight(name names.Name) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s := a.names[name]; s != nil {
		return s.inflight
	}
	return 0
}

// refused says whether a refusal of name over the limit is to be logged at
// now (once every busyLogEvery while the name is full), and how many were
// not logged before it.
func (a *keyAdmission) refused(name names.Name, now time.Time) (bool, uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.names[name]
	if s == nil {
		return true, 0
	}
	if !s.everLog || now.Sub(s.logged) >= busyLogEvery {
		n := s.unlogged
		s.logged, s.everLog, s.unlogged = now, true, 0
		return true, n
	}
	s.unlogged++
	return false, 0
}

// keyBusy answers a request by key refused over the limit for its name:
// 503, the fixed body, the service not contacted; logged by its rule's
// fixed word at most once every busyLogEvery for the name.
func (h *handler) keyBusy(w http.ResponseWriter, name names.Name) {
	if due, unlogged := h.p.keyBusy.refused(name, h.fwd.now()); due {
		h.fwd.log.Info("request answered by blue", "name", name.String(), "status", http.StatusServiceUnavailable, "rule", ruleKeyBusy, "not_logged", unlogged)
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	fixed(w, http.StatusServiceUnavailable, bodyKeyBusy)
}

// noKey answers a request on a name that takes keys alone without a live
// key of the name: the one fixed 404 of refuseKey, logged by its rule's
// fixed word at most once every busyLogEvery for the name, with the count of
// those not logged; never with the path or the key.
func (h *handler) noKey(w http.ResponseWriter, name names.Name) {
	if due, unlogged := h.p.keyBusy.noKeyRefused(name, h.fwd.now()); due {
		h.fwd.log.Info("request answered by blue", "name", name.String(), "status", http.StatusNotFound, "rule", ruleNoKey, "not_logged", unlogged)
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	fixed(w, http.StatusNotFound, bodyNotFoundKey)
}

// refuseKey writes one of blue's answers to a request on a name that takes
// keys: the fixed answer, which asks the client not to send the address on
// (SPEC §6, K-30), whatever the request held; every 404 of a key name is
// the same, byte for byte (K-32).
func (h *handler) refuseKey(w http.ResponseWriter, r *http.Request, name names.Name, code int, body, rule string) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	h.fwd.refuse(w, r, name, code, body, rule)
}
