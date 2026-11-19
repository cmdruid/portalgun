package admin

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

// splitAlternatives splits a usage line at each " | " that stands outside
// angle brackets: "<socket path | port>" is one word of the form.
func splitAlternatives(line string) []string {
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '<':
			depth++
		case line[i] == '>':
			depth--
		case depth == 0 && strings.HasPrefix(line[i:], " | "):
			out = append(out, line[start:i])
			start = i + 3
		}
	}
	return append(out, line[start:])
}

// usageCommands returns the command word sequences of the usage text: the
// words that stand before the first argument, option or bracket of each
// alternative. The first line, which holds the global options, has none.
func usageCommands(usage, program string) []string {
	var out []string
	lines := strings.Split(strings.TrimSpace(usage), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "usage:")
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, program+" ")
		if i == 0 && program == "portalgun" {
			continue
		}
		for _, alt := range splitAlternatives(line) {
			var words []string
			for _, w := range strings.Fields(alt) {
				if strings.ContainsAny(w, "<[-|") {
					break
				}
				words = append(words, w)
			}
			if len(words) > 0 {
				out = append(out, strings.Join(words, " "))
			}
		}
	}
	return out
}

// Proves SPEC §5 and §9: the manual page of portalgun holds every command
// word sequence and every option of the program's usage text, so that the
// page cannot fall behind the program.
func TestManPageHoldsTheUsage(t *testing.T) {
	page := manText(t, "portalgun.1")
	commands := usageCommands(fullUsage(), "portalgun")
	if len(commands) < 15 {
		t.Fatalf("read only %d commands from the usage text: %q", len(commands), commands)
	}
	for _, c := range commands {
		if !strings.Contains(page, c) {
			t.Errorf("the page does not hold the command %q", c)
		}
	}
	options := manOption.FindAllString(fullUsage(), -1)
	if len(options) < 15 {
		t.Fatalf("read only %d options from the usage text", len(options))
	}
	for _, o := range options {
		if !strings.Contains(page, o) {
			t.Errorf("the page does not hold the option %q", o)
		}
	}
}

// Proves SPEC §8 ("The responder's limits"): the page of portalgun says the
// firewall gateway add installs leaves UDP port 53 untracked and unlimited, and
// no longer that it limits what one source sends there.
func TestManPageFirewallLeavesUDP53(t *testing.T) {
	page := manText(t, "portalgun.1")
	if want := "keeps UDP to and from port 53 out of connection tracking, unlimited: red limits it itself"; !strings.Contains(page, want) {
		t.Errorf("the page does not hold %q", want)
	}
	if strings.Contains(page, "send to UDP port 53") {
		t.Error("the page still says the firewall limits UDP port 53")
	}
}

// Proves SPEC §8 ("Proposed for names under a wildcard"): the page of
// portalgun gives the three records of a wildcard, the exact delegation that
// verify requires, and how a wildcard and a portal under it are removed.
func TestManPageHoldsWhatWildcardsAdded(t *testing.T) {
	page := manText(t, "portalgun.1")
	for _, want := range []string{
		"_acme-challenge.label.zone", "tunnel.zone", "only by the DNS challenge",
		"and no other, found as a delegation", "probe.label.zone",
		"A portal under a wildcard is removed by its name", "holds the label back",
		"The machine must have a wildcard", "is active when its wildcard is",
		"the delegation of its challenge name",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
}

// Proves SPEC §9: the usage text and the manual page both list the exit
// statuses, including 3, a change that is kept though its push did not go
// through.
func TestExitStatusesAreListed(t *testing.T) {
	help := groupedUsage()
	page := manText(t, "portalgun.1")
	if want := "3 the change is kept; the push did not go through"; !strings.Contains(help, want) {
		t.Errorf("the usage text does not hold %q", want)
	}
	i := strings.Index(page, "EXIT STATUS")
	if i < 0 || !strings.Contains(page[i:], "The change was made and kept, but the push did not go through.") {
		t.Error("the page does not hold exit status 3 under EXIT STATUS")
	}
}
