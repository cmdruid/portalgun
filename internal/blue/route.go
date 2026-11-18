package blue

import (
	"net/http"
	"slices"
	"strings"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/names"
)

// The route (SPEC §6, "Proposed for phase O", O-10): an optional narrowing
// of a portal, open or restricted, that binds every request forwarded on it,
// whatever its credential. It is judged after the credential and after
// /.portalgun/, so that a request without a credential on a restricted
// portal never learns of it. What the client sent is judged as it sent it
// (r.RequestURI), never in its decoded form.

// maxRouteTarget is the most bytes of a request-target that may be on a
// route.
const maxRouteTarget = 8192

// Blue's answers to a request a route refuses.
const (
	bodyLength   = "length required\n"
	bodyTooLarge = "content too large\n"
)

// The rules of blue's answers to a request a route refuses, as the fixed
// words its log names them by. The log never holds the path or the query.
const (
	ruleRoute         = "request outside the portal's route"
	ruleRouteLength   = "body length not declared"
	ruleRouteTooLarge = "body larger than the route allows"
)

// routeTarget splits a request-target, exactly as the client sent it, into
// its path and its raw query (everything after the first "?", possibly
// empty), for the comparison with a route's path. ok is false for a target
// that cannot be on a route: one not beginning with "/" (so the absolute
// form and "*"), one with a "#", a backslash or a byte outside 0x21 to 0x7E
// anywhere, one longer than maxRouteTarget bytes. path is returned byte for
// byte, never decoded or cleaned: "/%78", "//x" and "/./x" come back as they
// are and simply fail the comparison. It is a pure function.
func routeTarget(requestURI string) (path, rawQuery string, ok bool) {
	if len(requestURI) > maxRouteTarget || len(requestURI) < 1 || requestURI[0] != '/' {
		return "", "", false
	}
	for i := 0; i < len(requestURI); i++ {
		c := requestURI[i]
		if c < 0x21 || c > 0x7E || c == '#' || c == '\\' {
			return "", "", false
		}
	}
	path, rawQuery, _ = strings.Cut(requestURI, "?")
	return path, rawQuery, true
}

// routeRefusal is the rule of a route on a request that passed the
// credential (SPEC §6, "Proposed for phase O", O-10, keeping K-27, K-35,
// K-36, K-37): its request-target must split (routeTarget) and its path be
// the route's, byte for byte; its method one of the route's, as received;
// it may ask for no upgrade; else 404. Then its body's length must be
// declared (411) and at most the route's largest (413). It returns 0 and
// what is forwarded (the path as compared and the raw query) for a request
// that passes, or the status and the rule's word. It is a pure function.
func routeRefusal(route *grant.Route, requestURI, method string, upgrade bool, contentLength int64) (code int, rule string, fw routedRequest) {
	path, rawQuery, ok := routeTarget(requestURI)
	switch {
	case !ok || path != route.Path || !slices.Contains(route.Methods, method) || upgrade:
		return http.StatusNotFound, ruleRoute, routedRequest{}
	case contentLength < 0:
		return http.StatusLengthRequired, ruleRouteLength, routedRequest{}
	case contentLength > route.MaxBody:
		return http.StatusRequestEntityTooLarge, ruleRouteTooLarge, routedRequest{}
	}
	return 0, "", routedRequest{path: path, rawQuery: rawQuery}
}

// routedRequest is what of a request on a route is forwarded: the route's
// path, exactly as it was compared, and the raw query as the client sent it.
type routedRequest struct {
	path     string
	rawQuery string
}

// asksUpgrade reports whether a request asks for an upgrade of any kind:
// an Upgrade header, or a Connection header that names "upgrade". (CONNECT,
// the extended CONNECT of HTTP/2 included, is refused before, by
// requestShape.)
func asksUpgrade(h http.Header) bool {
	_, ok := h["Upgrade"]
	return ok || hasToken(h["Connection"], "upgrade")
}

// routed applies the route of d's portal, if it has one, to a request that
// passed the credential, before a byte of its body is read or a 100
// Continue sent. Without a route it changes nothing and returns true. With
// one, a request routeRefusal refuses is answered here (on a restricted
// portal with blue's own headers) and false returned; one that passes has
// what is forwarded put in t.
func (h *handler) routed(w http.ResponseWriter, r *http.Request, name names.Name, d dest, t *target) bool {
	if d.e.Route == nil {
		return true
	}
	code, rule, fw := routeRefusal(d.e.Route, r.RequestURI, r.Method, asksUpgrade(r.Header), r.ContentLength)
	if code == 0 {
		t.route = &fw
		return true
	}
	ownAnswerHeaders(w.Header(), *t)
	body := bodyNotFound
	switch code {
	case http.StatusLengthRequired:
		body = bodyLength
	case http.StatusRequestEntityTooLarge:
		body = bodyTooLarge
	}
	h.fwd.refuse(w, r, name, code, body, rule)
	return false
}

// removedRoutedRequestHeader is the rule for the request headers blue
// removes from a request on a route (SPEC §6, "Proposed for phase O", O-10:
// a route forwards nothing but its one path and the methods it allows):
// those of removedRequestHeader, and those by which common frameworks take
// another method or another path than the request's, read as
// removedRequestHeader reads names. X-Forwarded-Method, -Uri, -Path and
// -Prefix are among the "x-forwarded-" names already. Without a route they
// pass.
func removedRoutedRequestHeader(name string) bool {
	if removedRequestHeader(name) {
		return true
	}
	switch headerRuleName(name) {
	case "x-http-method-override", "x-http-method", "x-method-override",
		"x-original-url", "x-rewrite-url", "x-original-method":
		return true
	}
	return false
}
