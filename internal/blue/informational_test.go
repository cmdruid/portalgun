package blue

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"sync"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/link"
)

// hintsService answers /early with a 103 carrying a Set-Cookie of blue's
// name, one of its own and X-Portalgun-Answer, then a plain 200; and
// /trailer with a body followed by trailers carrying the same, announced and
// unannounced.
func hintsService() http.Handler {
	blues := link.CookieName + "=evil; Path=/; Secure; HttpOnly"
	own := "theme=dark; Path=/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/early":
			h := w.Header()
			h.Add("Set-Cookie", blues)
			h.Add("Set-Cookie", own)
			h.Set(headerAnswer, "session-required")
			h.Set("Link", "</x>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			clear(h)
			_, _ = io.WriteString(w, "ok")
		case "/trailer":
			w.Header().Set("Trailer", "Set-Cookie, X-Portalgun-Answer, X-Own")
			_, _ = io.WriteString(w, "ok")
			w.Header().Add("Set-Cookie", blues)
			w.Header().Add("Set-Cookie", own)
			w.Header().Set(headerAnswer, "refused")
			w.Header().Set("X-Own", "kept")
			w.Header().Set(http.TrailerPrefix+"x-PORTALGUN-answer", "refused")
		}
	})
}

// Proves SPEC §6: on a link name a service sets no cookie of blue's and no
// X-Portalgun-Answer in an informational answer (a 103) or in its trailers,
// over HTTP/1.1 and HTTP/2; its own lines there pass.
//
// Proves SPEC §6 ("Proposed for phase O"): on an open name a service's informational answers and trailers are cleaned of blue's cookie and X-Portalgun-Answer as on a restricted one.
func TestInformationalAndTrailersOfALinkName(t *testing.T) {
	svc := httptest.NewServer(hintsService())
	t.Cleanup(svc.Close)
	f := startFixture(t, fixtureOpts{config: func(c *Config) { c.OwnUID = selfUID }})
	port := servicePort(t, svc)
	f.sendGrant(static(linkHost, grant.AccessRestricted, port), static(openHost, grant.AccessOpen, port))
	f.waitServing(linkHost, openHost)
	_, token := f.makeLink(t, linkHost, link.DefaultOptions())
	cookie := f.confirm(t, linkHost, token)

	own := "theme=dark; Path=/"
	for _, proto := range protocols {
		t.Run(proto.name, func(t *testing.T) {
			for _, c := range []struct {
				host           string
				wantSetCookies int
				wantAnswer     bool
			}{{linkHost, 1, false}, {openHost, 1, false}} {
				client := f.client(c.host, proto.h2)
				var mu sync.Mutex
				var hints []textproto.MIMEHeader
				trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
					mu.Lock()
					hints = append(hints, h)
					mu.Unlock()
					return nil
				}}
				req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), "GET", "https://"+c.host+"/early", nil)
				req.Header.Set("Cookie", link.CookieName+"="+cookie)
				if resp, _ := do(t, client, req); resp.StatusCode != http.StatusOK {
					t.Fatalf("%s /early: %d", c.host, resp.StatusCode)
				}
				mu.Lock()
				if len(hints) != 1 {
					t.Fatalf("%s: %d informational answers; want 1", c.host, len(hints))
				}
				h := http.Header(hints[0])
				mu.Unlock()
				if v := h.Values("Set-Cookie"); len(v) != c.wantSetCookies || !slices.Contains(v, own) {
					t.Errorf("%s 103 Set-Cookie %q", c.host, v)
				}
				if v := h.Values(headerAnswer); (len(v) > 0) != c.wantAnswer {
					t.Errorf("%s 103 X-Portalgun-Answer %q", c.host, v)
				}
				if h.Get("Link") == "" {
					t.Errorf("%s 103 lost its own Link line", c.host)
				}

				req, _ = http.NewRequest("GET", "https://"+c.host+"/trailer", nil)
				req.Header.Set("Cookie", link.CookieName+"="+cookie)
				resp, body := do(t, client, req)
				if resp.StatusCode != http.StatusOK || body != "ok" {
					t.Fatalf("%s /trailer: %d %q", c.host, resp.StatusCode, body)
				}
				tr := resp.Trailer
				if v := tr.Values("Set-Cookie"); len(v) != c.wantSetCookies || !slices.Contains(v, own) {
					t.Errorf("%s trailer Set-Cookie %q", c.host, v)
				}
				if v := tr.Values(headerAnswer); (len(v) > 0) != c.wantAnswer {
					t.Errorf("%s trailer X-Portalgun-Answer %q", c.host, v)
				}
				if tr.Get("X-Own") != "kept" {
					t.Errorf("%s trailer lost its own line: %v", c.host, tr)
				}
			}
		})
	}
}
