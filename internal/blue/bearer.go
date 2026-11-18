package blue

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/key"
	"github.com/cmdruid/portalgun/internal/names"
)

// A key's request (SPEC §6, "Proposed for phase O"): on a restricted portal,
// a request whose one Authorization line is a bearer token (key.Bearer)
// whose tagged hash the grant the request was routed by lists under the
// name, not expired by blue's time, before that grant's credentials_until
// (usableKey). Such a request is forwarded, the rule on requests other pages
// cause not applied to it (O-2, O-5). Nothing here logs the header.

// headerKey carries the key's identifier to the service, set by blue alone
// (SPEC §6, "Proposed for phase O", O-6).
const headerKey = "X-Portalgun-Key"

// keyRequest is a request that came with a valid key of its name: the key,
// as the grant lists it, and its hash.
type keyRequest struct {
	key  grant.Key
	hash key.Hash
}

// bearerKey is step 2 of the order on a restricted portal (SPEC §6,
// "Proposed for phase O", O-2, O-3): auth are the request's Authorization
// values as it carried them, d where it was routed, now blue's time in
// seconds. It returns the key if auth is one bearer token (key.Bearer) that
// usableKey finds among d's keys; anything else (no header, two lines,
// another scheme, a token out of bounds, unlisted, of another portal,
// expired, past the window) is no key. It is a pure function.
func bearerKey(auth []string, d dest, now int64) (*keyRequest, bool) {
	tok, ok := key.Bearer(auth)
	if !ok {
		return nil, false
	}
	h, ok := key.HashOf(tok)
	if !ok {
		return nil, false
	}
	k, ok := usableKey(d.keys, d.credsUntil, h, now)
	if !ok {
		return nil, false
	}
	return &keyRequest{key: k, hash: h}, true
}

// serveKey forwards a request that came with a valid key (bearerKey) on a
// restricted portal: within the portal's route if it has one, holding one
// of the name's places for requests by key (MaxKeyRequests, K-38) for as
// long as it is forwarded, a WebSocket's until it closes. The place is given
// back however the request ends: answered, the client gone, the service
// refused or unreachable, a panic (http.ErrAbortHandler). The forward is
// recorded under its key first, then the key is looked at again by the
// grant in force: a key that ends between the two is either seen here or
// finds the forward recorded when what it let through is cut
// (cutCredentials).
func (h *handler) serveKey(sw *stallWriter, r *http.Request, name names.Name, d dest, t target, kr *keyRequest) {
	t.key = kr
	if !h.routed(sw, r, name, d, &t) {
		return
	}
	if !h.p.keyBusy.enter(name, h.fwd.lim.maxKeyRequests) {
		ownHeaders(sw.Header())
		h.keyBusy(sw, name)
		return
	}
	defer h.p.keyBusy.leave(name)
	ctx, cancel := context.WithCancelCause(r.Context())
	forget := h.p.holdKeyForward(name, kr.hash, cancel)
	defer func() { forget(); cancel(nil) }()
	if !h.p.keyUsable(name, kr.hash) {
		cancel(errCredentialsEnded)
	}
	r = r.WithContext(ctx)
	// The service's answer on a restricted portal is cleaned of blue's
	// cookie and headers, its informational answers and trailers included
	// (O-5): nothing a service says there may pass for blue's.
	sw.informational = func(hd http.Header) { h.fwd.removeBlues(hd, name) }
	defer h.fwd.removeBlues(sw.Header(), name)
	h.forward(sw, r, t)
}

// The rule of the limit for each name, as its fixed word, and its answer:
// a 503 only a holder of a valid key can reach.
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
	fixed(w, http.StatusServiceUnavailable, bodyKeyBusy)
}
