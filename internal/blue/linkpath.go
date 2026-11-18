package blue

import (
	"context"
	"errors"
	"html"
	"io"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/names"
)

// The headers blue sets on a request it forwards by a session, and on open
// portals never (SPEC §6, "What the service receives").
const (
	headerLink    = "X-Portalgun-Link"
	headerPayload = "X-Portalgun-Payload"
	headerSession = "X-Portalgun-Session"
	// headerAnswer marks an answer blue gives in the service's place.
	headerAnswer = "X-Portalgun-Answer"
)

// maxConfirmBody is the most of a confirmation's body blue reads: "t=" and
// a token are 45 bytes.
const maxConfirmBody = 64

// logoutPath is where a visitor signs out (SPEC §6, "The exchange").
const logoutPath = link.Prefix + "logout"

// expiredCookie is the Set-Cookie line that removes the session cookie from
// a browser.
const expiredCookie = link.CookieName + "=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"

// The rules of blue's own answers on a link name, as the fixed words its
// log names them by.
const (
	ruleLinkPage        = "link page"
	ruleLinkTooSoon     = "link confirmed too soon after its page"
	ruleLinkUnusable    = "link not usable"
	ruleLinkLater       = "link usable but not now"
	ruleLinkConfirmed   = "link confirmed"
	ruleLinkMethod      = "method not allowed for a link"
	ruleLogout          = "signed out"
	ruleLogoutMethod    = "method not allowed for signing out"
	ruleOwnPath         = "path is blue's own"
	ruleNoSession       = "session required"
	ruleTooManySessions = "too many sessions on one connection"
	ruleOtherPage       = "request another page caused"
)

// The content policy of blue's own pages: nothing loaded, nothing run, no
// framing; the one form posts to the page's own origin.
const pagePolicy = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

const (
	pageHead = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>`
	pageBody = `</title></head><body>`
	pageEnd  = `</body></html>`

	// pageUnusable is the one page for every link that cannot be used
	// (SPEC §6: a 403 page that does not say which).
	pageUnusable = pageHead + `This link cannot be used` + pageBody +
		`<h1>This link cannot be used</h1><p>It may have expired or been used already. Ask whoever sent it for a new one.</p>` + pageEnd
	// pageNoSession is the 401's page. It says nothing about the service.
	pageNoSession = pageHead + `A link is needed` + pageBody +
		`<h1>A link is needed</h1><p>This page opens only by a link. Ask whoever runs it for one.</p>` + pageEnd
	// pageTryLater answers a confirmation of a usable link that cannot be
	// counted just now (SPEC §6, "Before phase B is built", items 8 and 9).
	pageTryLater = pageHead + `Try again later` + pageBody +
		`<h1>Try again later</h1><p>This link is good, but it cannot be used just now. Try again in a few minutes.</p>` + pageEnd
	// pageRefused answers a request that the rule on requests other pages
	// cause refuses (SPEC §6, "What protects a link and its session").
	pageRefused = pageHead + `Refused` + pageBody +
		`<h1>Refused</h1><p>This request came from another site, and this page does not take those.</p>` + pageEnd
	// pageSignedOut answers signing out.
	pageSignedOut = pageHead + `Signed out` + pageBody +
		`<h1>Signed out</h1><p>This browser no longer has access. A new link is needed to come back.</p>` + pageEnd

	// sentenceReplaces is said on the confirmation page to a browser that
	// already has a session of the name.
	sentenceReplaces = `<p>This browser already has access by another link. Continuing replaces it.</p>`

	bodyNotFound  = "not found\n"
	bodyConfirmed = "signed in; continue to /\n"
)

// confirmationPage is the page a usable link shows: one form with one
// button, no script, no style, nothing loaded. name is the handshake's
// validated name and token one that TokenFromQuery accepted and Check found
// usable; both are escaped anyway. replaces says that the browser already
// has a live session of the name, which continuing replaces.
func confirmationPage(name names.Name, token link.Token, replaces bool) string {
	n := html.EscapeString(name.String())
	more := ""
	if replaces {
		more = sentenceReplaces
	}
	return pageHead + `Continue to ` + n + pageBody +
		`<h1>` + n + `</h1><p>This link lets this browser into ` + n + `.</p>` + more +
		`<form method="post" action="` + link.Path + `"><input type="hidden" name="t" value="` +
		html.EscapeString(token.Reveal()) + `"><button type="submit">Continue</button></form>` + pageEnd
}

// ownHeaders are on every answer blue gives by itself on a link name.
func ownHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
}

// ownPage writes one of blue's HTML pages.
func ownPage(w http.ResponseWriter, code int, page string) {
	h := w.Header()
	ownHeaders(h)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", pagePolicy)
	h.Set("Content-Length", strconv.Itoa(len(page)))
	w.WriteHeader(code)
	_, _ = io.WriteString(w, page)
}

// ownText writes one of blue's short plain answers on a link name.
func ownText(w http.ResponseWriter, code int, body string) {
	ownHeaders(w.Header())
	fixed(w, code, body)
}

// isOwnPath reports whether a request's path is under /.portalgun/, which
// on a link name is blue's alone (SPEC §6). The path is the decoded one, so
// an escaped spelling is caught too, and is looked at as it came and as a
// service that cleans its paths would see it.
func isOwnPath(p string) bool {
	if strings.HasPrefix(p, link.Prefix) {
		return true
	}
	c := path.Clean("/" + p)
	return c == strings.TrimSuffix(link.Prefix, "/") || strings.HasPrefix(c, link.Prefix)
}

// forwarding is a request of a live session that is to be forwarded: the
// session, the request with a context that ending the session cancels, and
// the function the handler calls once the forward has returned.
type forwarding struct {
	session link.Session
	r       *http.Request
	done    func()
}

// marksOf are the header lines of r by which a browser says where a
// request came from, exactly as received.
func marksOf(r *http.Request) link.Marks {
	return link.Marks{
		Site:   r.Header["Sec-Fetch-Site"],
		Mode:   r.Header["Sec-Fetch-Mode"],
		Dest:   r.Header["Sec-Fetch-Dest"],
		Origin: r.Header["Origin"],
	}
}

// ownPath is step 1 of the order on a restricted portal (SPEC §6,
// "Proposed for phase O", O-2): a path under /.portalgun/ is blue's own,
// whatever Authorization holds. First the rule on requests that other pages
// cause (link.Judge), applied to the header lines exactly as received: a
// request it refuses is answered 403 and changes nothing. Then blue's
// answer (SPEC §6, "The exchange"): the link's page and its confirmation,
// signing out, or 404. upgrade says that the request asks for an upgrade,
// which the request-shape rule has already limited to a WebSocket's.
func (h *handler) ownPath(w http.ResponseWriter, r *http.Request, name names.Name, upgrade bool) {
	if v := link.Judge(name, r.Method, upgrade, marksOf(r)); v != link.Allowed {
		h.refused(w, r, name, v)
		return
	}
	switch r.URL.Path {
	case link.Path:
		h.exchange(w, r, name)
	case logoutPath:
		h.logout(w, r, name)
	default:
		h.fwd.logAnswer(name, http.StatusNotFound, ruleOwnPath)
		ownText(w, http.StatusNotFound, bodyNotFound)
	}
}

// sessionRequest is steps 3 and 4 of the order on a restricted portal
// (SPEC §6, "Proposed for phase O", O-2, O-4), for a request that is not on
// blue's own path and carries no valid key. A request with the cookie of a
// live session of the name is judged by the rule on requests that other
// pages cause (link.Judge, on the header lines exactly as received: 403 if
// it refuses, and nothing changes), then by the portal's route if it has
// one (routed), and only then is the session used: recorded on the
// connection and with the forward, and returned with true to be forwarded.
// Every other request gets blue's 401 (noSession), whatever its fetch marks
// and whatever Authorization holds. Blue's own answers are never registered
// with their session, so ending it cannot cancel them. t is the request's
// target, which the route completes.
func (h *handler) sessionRequest(w http.ResponseWriter, r *http.Request, name names.Name, d dest, t *target) (forwarding, bool) {
	now := h.p.timeNow()
	if value, ok := link.SessionCookie(r.Header["Cookie"]); ok && h.p.sessionLive(name, value, now) {
		if v := link.Judge(name, r.Method, t.websocket, marksOf(r)); v != link.Allowed {
			h.refused(w, r, name, v)
			return forwarding{}, false
		}
		if !h.routed(w, r, name, d, t) {
			return forwarding{}, false
		}
		if s, ok := h.p.session(name, value, now); ok {
			switch h.carries(r, name, s.ID) {
			case seenTooMany:
				// The connection is closed; there is nobody to answer. A
				// handler that returned having written nothing would be
				// answered 200 by the server, on the closed connection; this
				// ends the request with no answer at all, as failed does.
				panic(http.ErrAbortHandler)
			case seenRecorded:
				// The connection and the forward are recorded first, then the
				// session is looked at again: a session ended between the two
				// is either seen ended here, or finds both recorded when it
				// closes what it had open. It is looked at by blue's time
				// now, so that a credentials_until passed meanwhile is seen
				// here if the cut (cutCredentials) came before the record.
				ctx, cancel := context.WithCancelCause(r.Context())
				forget := h.p.holdForward(s.ID, cancel)
				done := func() { forget(); cancel(nil) }
				if h.p.sessionLive(name, value, h.p.timeNow()) {
					return forwarding{session: s, r: r.WithContext(ctx), done: done}, true
				}
				done()
			}
		}
	}
	h.noSession(w, name)
	return forwarding{}, false
}

// noSession is blue's refusal on a restricted portal (SPEC §6, "Proposed
// for phase O", O-4): 401, X-Portalgun-Answer: session-required, the page
// for no session, and WWW-Authenticate: Bearer, never another scheme. SPEC
// §11: blue closes the connection after it. Over HTTP/1.1 the server closes
// it after this answer; over HTTP/2 Go's server takes the header away and
// ends the connection gracefully (GOAWAY), letting other streams finish.
func (h *handler) noSession(w http.ResponseWriter, name names.Name) {
	// Programs with a wrong token meet this on every request: the line is
	// logged at most once every busyLogEvery for the name, with how many
	// were not logged before it. The answer is given every time.
	if due, unlogged := h.p.noSessionLog.due(name, h.fwd.now()); due {
		h.fwd.log.Info("request answered by blue", "name", name.String(), "status", http.StatusUnauthorized,
			"rule", ruleNoSession, "not_logged", unlogged)
	}
	w.Header().Set(headerAnswer, "session-required")
	w.Header().Set("WWW-Authenticate", "Bearer")
	w.Header().Set("Connection", "close")
	ownPage(w, http.StatusUnauthorized, pageNoSession)
}

// refused answers a request that the rule on requests other pages cause
// refuses: 403 with blue's page. An address that is the service's carries
// X-Portalgun-Answer: refused; one under /.portalgun/ is never the
// service's, and does not (SPEC §6, "Before phase B is built", item 7). The
// log holds the rule's fixed word and the part of it that refused, never a
// header's value.
func (h *handler) refused(w http.ResponseWriter, r *http.Request, name names.Name, v link.Refused) {
	h.fwd.log.Info("request answered by blue", "name", name.String(), "status", http.StatusForbidden,
		"rule", ruleOtherPage, "reason", v.String())
	if !isOwnPath(r.URL.Path) {
		w.Header().Set(headerAnswer, "refused")
	}
	ownPage(w, http.StatusForbidden, pageRefused)
}

// exchange answers /.portalgun/link:the confirmation page, the
// confirmation, or a refusal.
func (h *handler) exchange(w http.ResponseWriter, r *http.Request, name names.Name) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		tok, ok := link.TokenFromQuery(r.URL.RawQuery)
		if !ok {
			h.unusable(w, name, link.NotAToken)
			return
		}
		// Opening a link uses nothing and changes nothing, but when its
		// page was served.
		now := h.p.timeNow()
		if _, u := h.p.checkLink(name, tok, now); u != link.Usable {
			h.unusable(w, name, u)
			return
		}
		h.fwd.logAnswer(name, http.StatusOK, ruleLinkPage)
		h.page(w, r, name, tok, now)
	case http.MethodPost:
		h.confirm(w, r, name)
	default:
		h.fwd.logAnswer(name, http.StatusMethodNotAllowed, ruleLinkMethod)
		w.Header().Set("Allow", "GET, HEAD, POST")
		ownText(w, http.StatusMethodNotAllowed, bodyNotAllowed)
	}
}

// page serves the confirmation page of tok, a usable link of name, and
// records when, on the data path's steady clock.
func (h *handler) page(w http.ResponseWriter, r *http.Request, name names.Name, tok link.Token, now time.Time) {
	value, ok := link.SessionCookie(r.Header["Cookie"])
	replaces := ok && h.p.sessionLive(name, value, now)
	h.p.pageShown(tok.Hash(), h.fwd.now())
	ownPage(w, http.StatusOK, confirmationPage(name, tok, replaces))
}

// confirm is POST /.portalgun/link: the body must be "t=" and the token,
// at most maxConfirmBody bytes, read under the rule for slow bodies. A
// confirmation of a usable link that comes less than ConfirmAfter after its
// page was last served, or before blue has served it at all, is answered
// with the page, as the GET is, and changes nothing else. A use is counted
// and saved before the cookie is sent.
func (h *handler) confirm(w http.ResponseWriter, r *http.Request, name names.Name) {
	body, ok := h.readConfirmBody(w, r)
	if !ok {
		h.unusable(w, name, link.NotAToken)
		return
	}
	tok, ok := link.TokenFromBody(body)
	if !ok {
		h.unusable(w, name, link.NotAToken)
		return
	}
	now := h.p.timeNow()
	old, hasOld := link.SessionCookie(r.Header["Cookie"])
	made, u, err := h.p.confirmLink(name, tok, now, old, hasOld, h.fwd.now(), h.fwd.lim.confirmAfter)
	if errors.Is(err, errTooSoon) {
		h.fwd.logAnswer(name, http.StatusOK, ruleLinkTooSoon)
		h.page(w, r, name, tok, now)
		return
	}
	if err != nil {
		// The link is good, but its use was not counted and no session
		// exists: the visitor is told to try later, and the log says why.
		var reason string
		switch {
		case errors.Is(err, link.ErrRandom):
			reason = "no random bytes"
		case errors.Is(err, link.ErrSessionsFull):
			reason = "too many sessions"
		default:
			reason = "could not be saved"
		}
		h.fwd.log.Warn("link not confirmed", "name", name.String(), "reason", reason)
		if errors.Is(err, errNotSaved) {
			h.p.alarmLinks(linksUnsaved, "")
		}
		h.fwd.logAnswer(name, http.StatusServiceUnavailable, ruleLinkLater)
		ownPage(w, http.StatusServiceUnavailable, pageTryLater)
		return
	}
	if u != link.Usable {
		h.unusable(w, name, u)
		return
	}
	sess, cookie := made.sess, made.cookie
	h.fwd.log.Info("session made", "name", name.String(), "link", string(sess.Link), "session", string(sess.ID))
	if made.replaced != "" {
		h.fwd.log.Info("session ended", "name", name.String(), "session", string(made.replaced), "reason", "replaced")
		// The connection carrying this confirmation now belongs to the new
		// session, and is spared.
		spare, _ := connFrom(r.Context())
		h.p.closeSessions([]link.ID{made.replaced}, spare)
	}
	// The report's counts of links and sessions changed.
	h.p.nudgeReport()
	h.fwd.logAnswer(name, http.StatusSeeOther, ruleLinkConfirmed)
	c := &http.Cookie{
		Name:     link.CookieName,
		Value:    cookie,
		Path:     "/",
		MaxAge:   int(sess.Expires.Sub(now) / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	w.Header().Set("Set-Cookie", c.String())
	w.Header().Set("Location", "/")
	ownText(w, http.StatusSeeOther, bodyConfirmed)
}

// readConfirmBody reads at most maxConfirmBody bytes of a confirmation's
// body, under the rule for slow bodies. More, or an error, is no body.
func (h *handler) readConfirmBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, false
	}
	m := newBodyMeter(r.Body, r.ContentLength, http.NewResponseController(w), h.fwd.lim, h.fwd.now, h.fwd.after)
	defer m.finish()
	b, err := io.ReadAll(io.LimitReader(m, maxConfirmBody+1))
	if err != nil || len(b) > maxConfirmBody {
		return nil, false
	}
	return b, true
}

// unusable answers a link that cannot be used: one page for every reason,
// and the reason in the log alone (SPEC §6).
func (h *handler) unusable(w http.ResponseWriter, name names.Name, u link.Unusable) {
	h.fwd.log.Info("request answered by blue", "name", name.String(), "status", http.StatusForbidden,
		"rule", ruleLinkUnusable, "reason", u.String())
	ownPage(w, http.StatusForbidden, pageUnusable)
}

// logout is /.portalgun/logout (SPEC §6, "The exchange"). A POST ends the
// request's session, if it has a live one, and closes the session's other
// connections at once; the one carrying the request is closed after the
// answer. The cookie is expired whether there was a session or not. The
// body is ignored and not read. Any other method is answered 405.
func (h *handler) logout(w http.ResponseWriter, r *http.Request, name names.Name) {
	if r.Method != http.MethodPost {
		h.fwd.logAnswer(name, http.StatusMethodNotAllowed, ruleLogoutMethod)
		w.Header().Set("Allow", http.MethodPost)
		ownText(w, http.StatusMethodNotAllowed, bodyNotAllowed)
		return
	}
	if value, ok := link.SessionCookie(r.Header["Cookie"]); ok {
		spare, _ := connFrom(r.Context())
		h.p.endSession(name, value, h.p.timeNow(), spare)
	}
	h.fwd.logAnswer(name, http.StatusOK, ruleLogout)
	w.Header().Set("Set-Cookie", expiredCookie)
	// Over HTTP/1.1 the server closes the connection after this answer;
	// over HTTP/2 it sends GOAWAY and ends it once its streams are done.
	w.Header().Set("Connection", "close")
	ownPage(w, http.StatusOK, pageSignedOut)
}

// carries records on the request's connection that it carried a request of
// session id. A connection that has carried too many sessions is closed at
// once, and logged.
func (h *handler) carries(r *http.Request, name names.Name, id link.ID) seenResult {
	c, ok := connFrom(r.Context())
	if !ok || h.conns == nil {
		return seenGone
	}
	res := h.conns.see(c, id)
	if res == seenTooMany {
		closeNow(c)
		h.fwd.log.Warn("connection closed", "name", name.String(), "rule", ruleTooManySessions)
	}
	return res
}
