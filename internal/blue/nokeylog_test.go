package blue

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

// Proves SPEC §6 ("Proposed for phase K"): the refusals of requests without a live key are logged at most once a second for each name, each line with the count of those not logged before it; names are counted apart.
func TestNoKeyRefusedLogEvery(t *testing.T) {
	var a keyAdmission
	n1, n2 := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	t0 := time.Unix(1000, 0)
	steps := []struct {
		name     names.Name
		at       time.Duration
		due      bool
		unlogged uint64
	}{
		// Proves SPEC §6 ("Proposed for phase K"): the first refusal of a name is logged.
		{n1, 0, true, 0},
		// Proves SPEC §6 ("Proposed for phase K"): a refusal within a second of the last line is not logged.
		{n1, 300 * time.Millisecond, false, 0},
		// Proves SPEC §6 ("Proposed for phase K"): another name is counted apart.
		{n2, 400 * time.Millisecond, true, 0},
		{n1, 900 * time.Millisecond, false, 0},
		// Proves SPEC §6 ("Proposed for phase K"): a second after the last line, a refusal is logged with the count of those not logged.
		{n1, time.Second, true, 2},
		// Proves SPEC §6 ("Proposed for phase K"): after a line the count starts again from nothing.
		{n1, 3 * time.Second, true, 0},
	}
	for i, s := range steps {
		due, unlogged := a.noKeyRefused(s.name, t0.Add(s.at))
		if due != s.due || unlogged != s.unlogged {
			t.Fatalf("step %d: %v %d; want %v %d", i, due, unlogged, s.due, s.unlogged)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase K"): at most maxNoKeyNames names are counted at once; a name quiet for a second with nothing unlogged makes room, and while there is none a new name's refusals are not logged.
func TestNoKeyRefusedBounded(t *testing.T) {
	var a keyAdmission
	t0 := time.Unix(1000, 0)
	name := func(i int) names.Name { return mustName(t, "n"+strconv.Itoa(i)+".example.test") }
	for i := range maxNoKeyNames {
		if due, _ := a.noKeyRefused(name(i), t0); !due {
			t.Fatalf("name %d not logged", i)
		}
	}
	// One name has a refusal not yet logged: it keeps its place.
	if due, _ := a.noKeyRefused(name(0), t0.Add(time.Millisecond)); due {
		t.Fatal("a second refusal within the second was logged")
	}
	if due, _ := a.noKeyRefused(name(maxNoKeyNames), t0.Add(500*time.Millisecond)); due {
		t.Fatal("a new name was logged with every place taken within the second")
	}
	if due, _ := a.noKeyRefused(name(maxNoKeyNames), t0.Add(time.Second)); !due {
		t.Fatal("a new name was not logged once the quiet names made room")
	}
	if len(a.noKey.names) != 2 {
		t.Fatalf("%d names kept; want the one with refusals unlogged and the new one", len(a.noKey.names))
	}
	if due, unlogged := a.noKeyRefused(name(0), t0.Add(time.Second)); !due || unlogged != 1 {
		t.Fatalf("the kept name: %v %d", due, unlogged)
	}
}

// Proves SPEC §6 ("Proposed for phase K"): many requests without a key on a key name write at most one log line a second, with neither the key nor the path.
func TestNoKeyLogLimited(t *testing.T) {
	t.Skip("phase O: waits for O2a")
	w := startKeys(t)
	c := w.client(keySock, true)
	start := time.Now()
	const n = 20
	for i := range n {
		resp, body := get(t, c, "https://"+keySock+"/secret-path-"+strconv.Itoa(i), nil)
		wantKeyRefusal(t, "without a key", resp, body)
	}
	elapsed := time.Since(start)
	lines := 0
	for _, l := range w.log.all() {
		if strings.Contains(l, "rule=\""+ruleNoKey+"\"") || strings.Contains(l, "rule="+ruleNoKey) {
			lines++
		}
	}
	if lines < 1 || lines > 1+int(elapsed/time.Second) {
		t.Fatalf("%d log lines for %d refusals in %v", lines, n, elapsed)
	}
	noKeyLogged(t, w.log, "secret-path")
}
