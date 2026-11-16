package redcmd

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

var (
	manFontEscape = regexp.MustCompile(`\\f[BIRPX0-9]`)
	manSpaces     = regexp.MustCompile(`\s+`)
	manOption     = regexp.MustCompile(`--[a-z][a-z-]*`)
)

// manText reads a manual page and returns its text with the formatting
// marks of the man macros taken out, so that a command or an option can be
// looked for as it is typed.
func manText(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile("../../man/" + file)
	if err != nil {
		t.Fatalf("the manual page %s cannot be read: %v", file, err)
	}
	s := strings.ReplaceAll(string(b), `\-`, "-")
	s = manFontEscape.ReplaceAllString(s, "")
	return manSpaces.ReplaceAllString(s, " ")
}

// usageCommands returns the command word sequences of the usage text: the
// words that stand before the first argument, option or bracket of each
// line.
func usageCommands(usage, program string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(usage), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "usage:"))
		line = strings.TrimPrefix(line, program+" ")
		var words []string
		for _, w := range strings.Fields(line) {
			if strings.ContainsAny(w, "<[-|") {
				break
			}
			words = append(words, w)
		}
		if len(words) > 0 {
			out = append(out, strings.Join(words, " "))
		}
	}
	return out
}

// Proves SPEC §5 and §9: the manual page of portal-red holds every command
// and every option of the program's usage text, so that the page cannot fall
// behind the program.
func TestManPageHoldsTheUsage(t *testing.T) {
	page := manText(t, "portal-red.8")
	commands := usageCommands(usage, "portal-red")
	if len(commands) != 3 {
		t.Fatalf("read %d commands from the usage text, want 3: %q", len(commands), commands)
	}
	for _, c := range commands {
		if !strings.Contains(page, c) {
			t.Errorf("the page does not hold the command %q", c)
		}
	}
	options := manOption.FindAllString(usage, -1)
	if len(options) < 6 {
		t.Fatalf("read only %d options from the usage text", len(options))
	}
	for _, o := range options {
		if !strings.Contains(page, o) {
			t.Errorf("the page does not hold the option %q", o)
		}
	}
}

// Proves SPEC §8 ("The responder's answers"): the page of portal-red says
// that the responder runs whenever red serves with an address, whether or not
// a grant holds a wildcard, and answers the delegation of the challenge name
// of every label under the zone, values only for a wildcard held; it no
// longer says the responder runs only while a wildcard is held.
func TestManPageResponderAlwaysAnswers(t *testing.T) {
	page := manText(t, "portal-red.8")
	for _, want := range []string{
		"whether or not any grant holds a wildcard",
		"_acme-challenge.label.zone for every label",
		"so that the delegation can be verified before the wildcard is granted",
		"TXT with the values held for a wildcard a connected machine's grant holds",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
	if strings.Contains(page, "only while some grant holds a wildcard") {
		t.Error("the page still says the responder runs only while a wildcard is held")
	}
}

// Proves SPEC §8 ("The responder's limits"): the page of portal-red states
// the responder's limits as they are: UDP and TCP counted apart, the IPv6
// prefixes, the count of sources, the budget of full UDP answers, the
// truncated answer never silence, 256 TCP connections, 4 from one source, a
// second for the first question, 5 seconds or 8 questions; and the firewall
// leaves UDP port 53 untracked and unlimited. It no longer states 64
// connections.
func TestManPageHoldsTheResponderLimits(t *testing.T) {
	page := manText(t, "portal-red.8")
	for _, want := range []string{
		"at most 20 times a second over UDP, and 20 times a second over TCP, counted apart",
		"Over UDP a source is an IPv4 address or an IPv6 /64; over TCP an IPv4 address or an IPv6 /48.",
		"Each count holds at most 4096 sources",
		"at most 100 full answers at challenge names a second",
		"is never left unanswered",
		"at most 256 TCP connections, 4 from one source",
		"first question has not come whole within 1 second",
		"5 seconds or 8 questions",
		"out of connection tracking and does not limit it",
		"tries again while it runs",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
	if strings.Contains(page, "64 TCP connections") {
		t.Error("the page still states 64 TCP connections")
	}
}

// Proves SPEC §8 ("Where the responder listens"): the page of portal-red
// holds the file that the unit reads for the responder's address, the line
// in it, port 53 and the refusal of `gateway upgrade` for a host prepared before
// the responder existed.
func TestManPageHoldsWhereTheResponderListens(t *testing.T) {
	page := manText(t, "portal-red.8")
	for _, want := range []string{
		"/etc/portal-red/dns.conf", "PORTAL_RED_DNS=", "--listen-dns",
		"UDP and TCP", "portalgun gateway add again", "portalgun gateway upgrade refuses",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
}
