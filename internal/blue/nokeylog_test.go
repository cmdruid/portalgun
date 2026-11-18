package blue

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
)

// Proves SPEC §6 ("Proposed for phase N"): the refusals a name's log gate counts (a socket refused) are logged at most once a second for each name, each line with the count of those not logged before it; names are counted apart.
func TestLogGateEvery(t *testing.T) {
	var g nameLogGate
	n1, n2 := mustName(t, "a.example.test"), mustName(t, "b.example.test")
	t0 := time.Unix(1000, 0)
	steps := []struct {
		name     names.Name
		at       time.Duration
		due      bool
		unlogged uint64
	}{
		// Proves SPEC §6 ("Proposed for phase N"): the first refusal of a name is logged.
		{n1, 0, true, 0},
		// Proves SPEC §6 ("Proposed for phase N"): a refusal within a second of the last line is not logged.
		{n1, 300 * time.Millisecond, false, 0},
		// Proves SPEC §6 ("Proposed for phase N"): another name is counted apart.
		{n2, 400 * time.Millisecond, true, 0},
		{n1, 900 * time.Millisecond, false, 0},
		// Proves SPEC §6 ("Proposed for phase N"): a second after the last line, a refusal is logged with the count of those not logged.
		{n1, time.Second, true, 2},
		// Proves SPEC §6 ("Proposed for phase N"): after a line the count starts again from nothing.
		{n1, 3 * time.Second, true, 0},
	}
	for i, s := range steps {
		due, unlogged := g.due(s.name, t0.Add(s.at))
		if due != s.due || unlogged != s.unlogged {
			t.Fatalf("step %d: %v %d; want %v %d", i, due, unlogged, s.due, s.unlogged)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase N"): a log gate counts at most maxGateNames names at once; a name quiet for a second with nothing unlogged makes room, and while there is none a new name's refusals are not logged.
func TestLogGateBounded(t *testing.T) {
	var g nameLogGate
	t0 := time.Unix(1000, 0)
	name := func(i int) names.Name { return mustName(t, "n"+strconv.Itoa(i)+".example.test") }
	for i := range maxGateNames {
		if due, _ := g.due(name(i), t0); !due {
			t.Fatalf("name %d not logged", i)
		}
	}
	// One name has a refusal not yet logged: it keeps its place.
	if due, _ := g.due(name(0), t0.Add(time.Millisecond)); due {
		t.Fatal("a second refusal within the second was logged")
	}
	if due, _ := g.due(name(maxGateNames), t0.Add(500*time.Millisecond)); due {
		t.Fatal("a new name was logged with every place taken within the second")
	}
	if due, _ := g.due(name(maxGateNames), t0.Add(time.Second)); !due {
		t.Fatal("a new name was not logged once the quiet names made room")
	}
	if len(g.names) != 2 {
		t.Fatalf("%d names kept; want the one with refusals unlogged and the new one", len(g.names))
	}
	if due, unlogged := g.due(name(0), t0.Add(time.Second)); !due || unlogged != 1 {
		t.Fatalf("the kept name: %v %d", due, unlogged)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the Authorization header is never logged: blue's log holds no token, valid, wrong, malformed or of another scheme, after requests forwarded by key, refused with the 401 and refused by the route, on a restricted portal and an open one; nor the path or the query of any of them.
func TestNoTokenLogged(t *testing.T) {
	w := startKeys(t)
	made := w.newKey(t, keySock, 0)
	routed := w.newKey(t, keyPort, 0)
	wrong := strings.Repeat("W", 40)
	c := w.client(keySock, true)
	for _, auth := range []string{"Bearer " + made.Key, "Bearer " + wrong, "Bearer  " + wrong + " x", "Basic " + wrong} {
		resp, _ := get(t, c, "https://"+keySock+"/secret-path?secret-query", http.Header{"Authorization": {auth}})
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%d", resp.StatusCode)
		}
	}
	// A route's refusal of a valid key.
	resp, _ := get(t, w.client(keyPort, true), "https://"+keyPort+"/secret-path?secret-query", bearerHeader(routed.Key))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("off the route: %d", resp.StatusCode)
	}
	// An open portal passes the header as it came, and logs nothing of it.
	if resp, _ := get(t, w.client(keyOpen, true), "https://"+keyOpen+"/secret-path?secret-query", bearerHeader(wrong)); resp.StatusCode != http.StatusOK {
		t.Fatalf("open: %d", resp.StatusCode)
	}
	noKeyLogged(t, w.log, made.Key, routed.Key, wrong, "secret-path", "secret-query", "Bearer", "Basic")
	if !logged(w.log, "request answered by blue", "status=401", "rule="+ruleNoSession) {
		t.Fatal("the refusals are not logged by their rule")
	}
}
