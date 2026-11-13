package blue

import (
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

// The headers blue sets on a request it forwards on a link name, and on
// open names never (SPEC §6, "What the service receives").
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

// The rules of blue's own answers on a link name, as the fixed words its
// log names them by.
const (
	ruleLinkPage      = "link page"
	ruleLinkUnusable  = "link not usable"
	ruleLinkConfirmed = "link confirmed"
	ruleLinkMethod    = "method not allowed for a link"
	ruleOwnPath       = "path is blue's own"
	ruleNoSession     = "session required"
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

	bodyNotFound  = "not found\n"
	bodyConfirmed = "signed in; continue to /\n"
)

// confirmationPage is the page a usable link shows: one form with one
// button, no script, no style, nothing loaded. name is the handshake's
// validated name and token one that TokenFromQuery accepted and Check found
// usable; both are escaped anyway.
func confirmationPage(name names.Name, token link.Token) string {
	n := html.EscapeString(name.String())
	return pageHead + `Continue to ` + n + pageBody +
		`<h1>` + n + `</h1><p>This link lets this browser into ` + n + `.</p>` +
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

// linkName applies the request path of a link name (SPEC §6, "The
// exchange"). It answers every path under /.portalgun/ itself, and any
// request without a live session; it returns the session, and true, only
// for a request to be forwarded.
//
// The rule on requests that other pages cause, and the removal of blue's
// cookie before forwarding, are a later step; they belong at the top of
// this function and before the forward, respectively.
func (h *handler) linkName(w http.ResponseWriter, r *http.Request, name names.Name) (link.Session, bool) {
	if isOwnPath(r.URL.Path) {
		if r.URL.Path == link.Path {
			h.exchange(w, r, name)
			return link.Session{}, false
		}
		h.fwd.logAnswer(name, http.StatusNotFound, ruleOwnPath)
		ownText(w, http.StatusNotFound, bodyNotFound)
		return link.Session{}, false
	}
	now := h.p.timeNow()
	if value, ok := link.SessionCookie(r.Header["Cookie"]); ok {
		if s, ok := h.p.session(name, value, now); ok {
			return s, true
		}
	}
	h.fwd.logAnswer(name, http.StatusUnauthorized, ruleNoSession)
	w.Header().Set(headerAnswer, "session-required")
	// SPEC §11: on a link name, blue closes a connection after answering a
	// request that had no session. Over HTTP/1.1 the server closes it after
	// this answer; over HTTP/2 Go's server takes the header away and ends
	// the connection gracefully (GOAWAY), letting other streams finish.
	w.Header().Set("Connection", "close")
	ownPage(w, http.StatusUnauthorized, pageNoSession)
	return link.Session{}, false
}

// exchange answers /.portalgun/link: the confirmation page, the
// confirmation, or a refusal.
func (h *handler) exchange(w http.ResponseWriter, r *http.Request, name names.Name) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		tok, ok := link.TokenFromQuery(r.URL.RawQuery)
		if !ok {
			h.unusable(w, name, link.NotAToken)
			return
		}
		// Opening a link uses nothing and changes nothing.
		if _, u := h.p.checkLink(name, tok, h.p.timeNow()); u != link.Usable {
			h.unusable(w, name, u)
			return
		}
		h.fwd.logAnswer(name, http.StatusOK, ruleLinkPage)
		ownPage(w, http.StatusOK, confirmationPage(name, tok))
	case http.MethodPost:
		h.confirm(w, r, name)
	default:
		h.fwd.logAnswer(name, http.StatusMethodNotAllowed, ruleLinkMethod)
		w.Header().Set("Allow", "GET, HEAD, POST")
		ownText(w, http.StatusMethodNotAllowed, bodyNotAllowed)
	}
}

// confirm is POST /.portalgun/link: the body must be "t=" and the token,
// at most maxConfirmBody bytes, read under the rule for slow bodies. A use
// is counted and saved before the cookie is sent.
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
	sess, cookie, u, err := h.p.confirmLink(name, tok, now)
	if err != nil {
		reason := "could not be saved"
		if errors.Is(err, link.ErrRandom) {
			reason = "no random bytes"
		}
		// The use was not counted and no session exists: the visitor gets
		// the page for a link that cannot be used, and the log the truth.
		h.fwd.log.Warn("link not confirmed", "name", name.String(), "reason", reason)
		h.unusable(w, name, link.Usable)
		return
	}
	if u != link.Usable {
		h.unusable(w, name, u)
		return
	}
	h.fwd.log.Info("session made", "name", name.String(), "link", string(sess.Link), "session", string(sess.ID))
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
// and the reason in the log alone (SPEC §6). u is Usable when the link was
// usable but its use could not be saved.
func (h *handler) unusable(w http.ResponseWriter, name names.Name, u link.Unusable) {
	reason := u.String()
	if u == link.Usable {
		reason = "not saved"
	}
	h.fwd.log.Info("request answered by blue", "name", name.String(), "status", http.StatusForbidden,
		"rule", ruleLinkUnusable, "reason", reason)
	ownPage(w, http.StatusForbidden, pageUnusable)
}
