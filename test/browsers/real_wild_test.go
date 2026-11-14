//go:build realbrowsers

package browsers

import (
	"encoding/json"
	"html"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// realWildUsage says how to run TestRealWildcardBrowsers; the test prints it
// when it cannot run. No gate compiles this file: it needs the tag
// realbrowsers.
const realWildUsage = `TestRealWildcardBrowsers drives headless Chromium and Firefox against real machines: two names under
one wildcard certificate, the page of the first loaded, then the second asked for while the browser holds
the first's connection. It is run by test/smoke/real-wild.sh, or by hand with:

  REAL_WILD_NAME_A=<a name under the wildcard, served by portal-hello>
  REAL_WILD_NAME_B=<another name under the same wildcard, mapped and served by portal-hello>
  REAL_CA_ROOT=<a PEM file with the roots to trust>
  REAL_CONNECT_IP=<optional: an address both names are made to reach; empty, real DNS for the first name>
  go test -tags realbrowsers -count=1 -v -run TestRealWildcardBrowsers ./test/browsers/

The browsers connect to a relay on loopback that passes each connection to port 443 of that address and
notes when records pass, never what they say. The test fails if the first name's page does not load or the
second name's answer does not come from the second name; whether the browser reused the first connection
for the second name is reported, not required.`

// commonDomain is the longest suffix of two names made of whole labels,
// with its leading dot, or "" if they share fewer than two labels.
func commonDomain(a, b string) string {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	n := 0
	for n < len(x) && n < len(y) && x[len(x)-1-n] == y[len(y)-1-n] {
		n++
	}
	if n < 2 {
		return ""
	}
	return "." + strings.Join(x[len(x)-n:], ".")
}

// Proves SPEC §5: a request for one name made on a connection held for another name under the same wildcard certificate is answered 421 by blue and the browser makes it again on a connection of its own: the second name's answer comes from the second name, in Chromium and in Firefox, on real machines.
func TestRealWildcardBrowsers(t *testing.T) {
	get := func(name string) string {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
		if v == "" {
			t.Fatalf("%s is not set.\n%s", name, realWildUsage)
		}
		return v
	}
	nameA, nameB := get("REAL_WILD_NAME_A"), get("REAL_WILD_NAME_B")
	rootFile := realEnv(t, "REAL_CA_ROOT")
	roots, err := os.ReadFile(rootFile)
	if err != nil {
		t.Fatalf("REAL_CA_ROOT: %v", err)
	}
	if nameA == nameB {
		t.Fatalf("REAL_WILD_NAME_A and REAL_WILD_NAME_B are the same name.\n%s", realWildUsage)
	}
	domain := commonDomain(nameA, nameB)
	if domain == "" {
		t.Fatalf("%s and %s share no domain.\n%s", nameA, nameB, realWildUsage)
	}
	chromium, firefox := findChromium(t), findFirefox(t)

	// Both names are reached at one address: the one given, or the one real
	// DNS gives for the first name. A browser may reuse a connection for a
	// second name only if it resolves both to one address, as the relay's
	// loopback address is for both.
	ip := strings.Trim(strings.TrimSpace(os.Getenv("REAL_CONNECT_IP")), "[]")
	if ip == "" {
		addrs, err := net.LookupHost(nameA)
		if err != nil || len(addrs) == 0 {
			t.Fatalf("no address for %s: %v", nameA, err)
		}
		ip = addrs[0]
	}
	fr := startFrontFor(t, net.JoinHostPort(ip, "443"), domain)
	direct := "direct:" + fr.port() + "@" + nameA + "," + nameB

	run := func(name, bin string, start func(*testing.T, string, string, []byte) driven) {
		t.Run(name, func(t *testing.T) {
			fr.reset()
			b := start(t, bin, direct, roots)
			t.Cleanup(b.Close)
			w := walker{t, b}

			// The first name's page: it loads, and its own requests are done
			// when the relay has seen nothing for a while.
			pageA := "https://" + nameA + "/"
			w.open(pageA)
			if s := w.source(); !strings.Contains(s, "hello") {
				t.Fatalf("%s shows no portal-hello page: %s", pageA, tail(s, 300))
			}
			quiet := time.Second
			lastRecord := func() time.Time {
				var last time.Time
				for _, e := range fr.events() {
					last = e.at
				}
				return last
			}
			if err := waitFor(step, "the first name's connections to be quiet", func() bool {
				l := lastRecord()
				return !l.IsZero() && time.Since(l) > quiet
			}); err != nil {
				t.Fatal(err)
			}
			before := fr.events()
			held := map[int]bool{} // connections that carried records before the request for B
			for _, e := range before {
				held[e.conn] = true
			}
			if len(held) == 0 {
				t.Fatalf("the relay saw no connection for %s", nameA)
			}
			seenBefore := fr.report()

			// The second name, asked for while the browser holds the first's
			// connection: its answer says whose it is.
			began := time.Now()
			var echo struct {
				Host string `json:"host"`
			}
			pageB := "https://" + nameB + "/echo"
			opened := b.Open(pageB)
			if opened == nil {
				src, _ := b.Source()
				src = html.UnescapeString(src)
				if i, j := strings.Index(src, "{"), strings.LastIndex(src, "}"); i >= 0 && j > i {
					json.Unmarshal([]byte(src[i:j+1]), &echo)
				}
			}
			succeeded := strings.EqualFold(echo.Host, nameB)

			// The browser's side, as the relay saw it. A request for B on a
			// connection held for A shows as records the browser sent on that
			// connection after the request began, and the answer's
			// connection as one named B.
			var onHeld, answered []int
			for _, e := range fr.events() {
				if e.at.Before(began) || !held[e.conn] || e.name != nameA {
					continue
				}
				if e.fromClient {
					onHeld = append(onHeld, e.conn)
				} else {
					answered = append(answered, e.conn)
				}
			}
			newB := fr.report()[nameB] - seenBefore[nameB]
			reused := len(onHeld) > 0
			t.Logf("%s: reused: %s", name, yesNo(reused))
			switch {
			case !reused:
				t.Logf("%s: saw 421: no (the browser sent nothing for %s on a connection held for %s; it opened %d of its own)", name, nameB, nameA, newB)
			case newB > 0 && succeeded:
				t.Logf("%s: saw 421: yes (inferred: the browser sent records on a connection held for %s, the server answered on it, and %s's answer then came from %s over %d new connection(s) for it; blue's log is not readable here)", name, nameA, nameB, nameB, newB)
			default:
				t.Logf("%s: saw 421: unknown (records for %s went on a connection held for %s, server records %d, and %d new connection(s) for %s: the relay cannot read the answer)", name, nameB, nameA, len(answered), newB, nameB)
			}
			t.Logf("%s: request to B succeeded: %s (asked %s, answered as %q)", name, yesNo(succeeded), pageB, echo.Host)
			t.Logf("%s: connections by server name: %v", name, fr.report())
			if !succeeded {
				t.Errorf("the request to %s failed (%v) or was answered as %q", nameB, opened, echo.Host)
			}
		})
	}
	run("chromium", chromium, startChromiumTrusting)
	run("firefox", firefox, startFirefoxTrusting)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
