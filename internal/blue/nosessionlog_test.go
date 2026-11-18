package blue

import (
	"net/http"
	"strings"
	"testing"
)

// Proves SPEC §6 ("Proposed for phase O"): a flood of requests without a credential on a restricted portal is each answered with the 401 but logged at most once a second for the name, each line with the count of those not logged before it; and no token is in the log.
func TestNoSessionLogLimited(t *testing.T) {
	w := startKeys(t)
	wrong := strings.Repeat("W", 40)
	c := w.client(keySock, true)
	const flood = 30
	for i := 0; i < flood; i++ {
		resp, _ := get(t, c, "https://"+keySock+"/secret-path?secret-query", http.Header{"Authorization": {"Bearer " + wrong}})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("request %d: %d", i, resp.StatusCode)
		}
	}
	var lines []string
	for _, l := range w.log.all() {
		if strings.Contains(l, " request answered by blue") && strings.Contains(l, "rule="+ruleNoSession) {
			lines = append(lines, l)
		}
	}
	// A slow machine may cross one second's edge; never one line a request.
	if len(lines) < 1 || len(lines) > 3 {
		t.Fatalf("%d lines for %d refusals:\n%s", len(lines), flood, strings.Join(lines, "\n"))
	}
	if !strings.Contains(lines[0], "not_logged=0") {
		t.Fatalf("the first line has a count: %s", lines[0])
	}
	noKeyLogged(t, w.log, wrong, "secret-path", "secret-query")
}
