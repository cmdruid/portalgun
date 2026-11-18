package blue

import (
	"net/http"
	"slices"
	"testing"
)

// Proves SPEC §6 ("Proposed for phase O"): every forwarded answer is cleaned of what only blue may send, an open portal's included: a service behind an open portal cannot set blue's cookie, by its name in any case, trimmed, with an empty name (=__Host-portalgun.session=…) or with no equals sign, nor send X-Portalgun-Answer; its own cookies arrive in order; over HTTP/1.1 and HTTP/2.
func TestOpenPortalAnswerCleaned(t *testing.T) {
	f, _ := startRules(t)
	var kept []string
	for _, c := range serviceCookies() {
		if !c.blues {
			kept = append(kept, c.line)
		}
	}
	for _, p := range protocols {
		t.Run(p.name, func(t *testing.T) {
			c := f.client(openHost, p.h2)
			resp, _ := get(t, c, "https://"+openHost+"/cookies", nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%d", resp.StatusCode)
			}
			if v := resp.Header.Values("Set-Cookie"); !slices.Equal(v, kept) {
				t.Fatalf("Set-Cookie %q; want %q", v, kept)
			}
			resp, _ = get(t, c, "https://"+openHost+"/answer", nil)
			if v := resp.Header.Values(headerAnswer); resp.StatusCode != http.StatusOK || len(v) != 0 {
				t.Fatalf("%d, X-Portalgun-Answer %q", resp.StatusCode, v)
			}
		})
	}
}
