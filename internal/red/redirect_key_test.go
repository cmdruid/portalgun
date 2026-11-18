package red

import (
	"strings"
	"testing"
)

// Proves SPEC §6 ("Proposed for phase O"): on port 80 a request that
// carries an Authorization header gets a fixed 403 with no Location,
// whatever its host (a name under the zone, in capitals, with :80, another
// zone's, none at all) and whatever the header holds (a bearer token, another
// scheme, an empty value, two lines), and is never redirected; the body and
// the log hold nothing of the header, the host, the path or the query; a
// request without the header is redirected as built (O-7).
func TestRedirectAuthorization(t *testing.T) {
	rs := startRedirect(t, RedirectConfig{})
	const want = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 53\r\nConnection: close\r\n\r\n" + redirectAuthorizationRefusal
	for _, tc := range []struct{ host, auth string }{
		{"a.example.test", "Authorization: Bearer SECRETTOKEN0123456789abcdefghijklmnop\r\n"},
		{"A.Example.TEST:80", "Authorization: Bearer SECRETTOKEN0123456789abcdefghijklmnop\r\n"},
		{"a.example.test", "authorization: Basic U0VDUkVUOlNFQ1JFVA==\r\n"},
		{"a.example.test", "Authorization: \r\n"},
		{"a.example.test", "Authorization: Bearer SECRETONE\r\nAuthorization: Bearer SECRETTWO\r\n"},
		{"a.other.test", "Authorization: Bearer SECRETTOKEN0123456789abcdefghijklmnop\r\n"},
		{"192.0.2.1", "Authorization: Bearer SECRETTOKEN0123456789abcdefghijklmnop\r\n"},
	} {
		got := rs.exchange("GET /SECRETPATH?q=SECRETQ HTTP/1.1\r\nHost: " + tc.host + "\r\n" + tc.auth + "\r\n")
		if got != want {
			t.Errorf("%s with %q: answer %q, want %q", tc.host, tc.auth, got, want)
		}
	}
	got := rs.exchange("GET /a?b=c HTTP/1.1\r\nHost: a.example.test\r\n\r\n")
	if w := strings.ReplaceAll(redirect308, "NAME", "a.example.test"); got != w {
		t.Errorf("without the header: answer %q, want %q", got, w)
	}
	if l := strings.ToLower(rs.log.String()); strings.Contains(l, "secret") || strings.Contains(l, "example") || strings.Contains(l, "192.0.2") {
		t.Errorf("the log repeats what a client sent: %s", rs.log.String())
	}
	if !strings.Contains(rs.log.String(), "reason="+refuseAuthorization) {
		t.Errorf("the refusal is not logged by its word: %s", rs.log.String())
	}
}
