package blue

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

// Proves SPEC §8 ("Proposed for phase P"): blue's own answers are logged at most once a second for each served entry and rule, a wildcard portal counting as one entry whatever names a visitor invents under it, and the next line says how many were left out (stage (ii) review, finding 7).
func TestAnswerLogGatedByEntry(t *testing.T) {
	var buf bytes.Buffer
	now := time.Unix(1_800_000_000, 0)
	f := newForwarder(slog.New(slog.NewTextHandler(&buf, nil)), limits{}, func() time.Time { return now }, machineAfter)
	wild := mustName(t, "sites.example.test")
	f.entryOf = func(n names.Name) (names.Name, string) {
		if strings.HasSuffix(n.String(), ".sites.example.test") {
			return wild, wildcardPrefix + wild.String()
		}
		return n, n.String()
	}
	lines := func() []string {
		var out []string
		for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if l != "" {
				out = append(out, l)
			}
		}
		buf.Reset()
		return out
	}
	for i := range 100 {
		f.logAnswer(mustName(t, "x"+strings.Repeat("y", i%40)+".sites.example.test"), 421, ruleMisdirected)
	}
	if l := lines(); len(l) != 1 || !strings.Contains(l[0], "name=*.sites.example.test") || !strings.Contains(l[0], "not_logged=0") {
		t.Fatalf("100 invented names: %q", l)
	}
	// Another rule, and another entry, are gated apart.
	f.logAnswer(mustName(t, "a.sites.example.test"), 405, ruleConnect)
	f.logAnswer(mustName(t, "app.example.test"), 421, ruleMisdirected)
	f.logAnswer(mustName(t, "app.example.test"), 421, ruleMisdirected)
	if l := lines(); len(l) != 2 {
		t.Fatalf("another rule and another entry: %q", l)
	}
	// A second later, the next line says how many were left out.
	now = now.Add(busyLogEvery)
	f.logAnswer(mustName(t, "z.sites.example.test"), 421, ruleMisdirected)
	if l := lines(); len(l) != 1 || !strings.Contains(l[0], "not_logged=99") {
		t.Fatalf("a second later: %q", l)
	}
}
