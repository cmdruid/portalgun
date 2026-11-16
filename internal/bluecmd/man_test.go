package bluecmd

import (
	"os"
	"path/filepath"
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
// marks of the man macros taken out, so that a command, an option or a name
// can be looked for as it is typed.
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

// Proves SPEC §5 and §9: the manual page of portal-blue holds every command
// word sequence and every option of the program's usage text, so that the
// page cannot fall behind the program.
func TestManPageHoldsTheUsage(t *testing.T) {
	page := manText(t, "portal-blue.1")
	commands := usageCommands(usageLine, "portal-blue")
	if len(commands) < 8 {
		t.Fatalf("read only %d commands from the usage text: %q", len(commands), commands)
	}
	for _, c := range commands {
		if !strings.Contains(page, c) {
			t.Errorf("the page does not hold the command %q", c)
		}
	}
	options := manOption.FindAllString(usageLine, -1)
	if len(options) < 10 {
		t.Fatalf("read only %d options from the usage text", len(options))
	}
	for _, o := range options {
		if !strings.Contains(page, o) {
			t.Errorf("the page does not hold the option %q", o)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the SYNOPSIS of the page of
// portal-blue lists every full form of the usage text, each as one run of
// words in the order the usage gives them, and no line of the page is
// longer than 80 characters (L-20, L-1).
func TestManPageHoldsTheFullForms(t *testing.T) {
	b, err := os.ReadFile("../../man/portal-blue.1")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	from, to := strings.Index(text, ".SH SYNOPSIS"), strings.Index(text, ".SH DESCRIPTION")
	if from < 0 || to < from {
		t.Fatal("the page has no SYNOPSIS before its DESCRIPTION")
	}
	var words []string
	for _, line := range strings.Split(text[from:to], "\n") {
		if strings.HasPrefix(line, ".B ") {
			words = append(words, strings.ReplaceAll(strings.TrimPrefix(line, ".B "), `"`, ""))
		}
	}
	synopsis := strings.ReplaceAll(strings.Join(words, " "), `\-`, "-")
	synopsis = manSpaces.ReplaceAllString(manFontEscape.ReplaceAllString(synopsis, ""), " ")
	forms := strings.Split(strings.TrimPrefix(usageLine, "usage: "), "\n")
	if len(forms) < 17 {
		t.Fatalf("read only %d forms from the usage text", len(forms))
	}
	for _, f := range forms {
		f = strings.NewReplacer("<", "", ">", "").Replace(strings.TrimSpace(f))
		if !strings.Contains(synopsis, f) {
			t.Errorf("the SYNOPSIS lacks the form %q", f)
		}
	}
	for i, line := range strings.Split(text, "\n") {
		if len(line) > 80 {
			t.Errorf("line %d of the page is %d characters long", i+1, len(line))
		}
	}
}

// Proves SPEC §5 and §6: the page of portal-blue gives a service the exact
// names it relies on: the three request headers, the header that marks
// blue's own answer with both its values, the session cookie, the two
// paths, and each option of `link new`.
func TestManPageHoldsWhatAServiceRelaysOn(t *testing.T) {
	page := manText(t, "portal-blue.1")
	for _, want := range []string{
		"X-Portalgun-Link",
		"X-Portalgun-Payload",
		"X-Portalgun-Session",
		"X-Portalgun-Answer",
		"session-required",
		"refused",
		"__Host-portalgun.session",
		"/.portalgun/link",
		"/.portalgun/logout",
		"--ttl", "--uses", "--session", "--idle", "--payload",
		"FOR SERVICES BEHIND A LINK PORTAL",
		"FOR SITES BEHIND A PUBLIC PORTAL",
		"ASKING FOR A PORTAL",
		"frame-ancestors 'self'",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
}

// Proves SPEC §5: a manual page is plain ASCII with no line longer than 100
// characters, so that it reads the same everywhere.
func TestManPagesArePlain(t *testing.T) {
	files, err := filepath.Glob("../../man/*.[0-9]")
	if err != nil || len(files) != 3 {
		t.Fatalf("want the three manual pages, found %d (%v)", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if len(line) > 100 {
				t.Errorf("%s line %d is %d characters long", f, i+1, len(line))
			}
			for j := 0; j < len(line); j++ {
				if line[j] >= 0x80 {
					t.Errorf("%s line %d holds a byte that is not ASCII", f, i+1)
					break
				}
			}
		}
	}
}

// Proves SPEC §8 (wildcards, "Standing rules" and "what building steps C3 to
// C5 settled"): the page of portal-blue names each alarm that wildcards
// added, by the words on its line, and the rules of map and unmap that an
// operator relies on.
func TestManPageHoldsWhatWildcardsAdded(t *testing.T) {
	page := manText(t, "portal-blue.1")
	for _, want := range []string{
		"mappings unread", "mappings unsaved", "owner taken", "owner unknown",
		"certificate name", "every fifteen seconds",
		"the wildcard's account", "root and the service's own account can unmap",
		"is served only while it is mapped",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the section ASKING FOR A PORTAL
// gives the three steps, the socket-naming rule, the route and unlisted
// rules and who sets a key's longest life; the page no longer cancels a
// request by name or says that key access is not asked for yet.
func TestManPageHoldsTheAskFlow(t *testing.T) {
	page := manText(t, "portal-blue.1")
	for _, want := range []string{
		"1. Ask.", "2. The admin approves.", "3. Make a key or a link.",
		"portal-blue key new socket name",
		"named after the account", "the account's name, a hyphen and more",
		"requested an unlisted portal", "portalgun approve machine/first 8 digits",
		"is required exactly when the access has key",
		"is set by the admin", "REQUEST", "ask --cancel id",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
	for _, gone := range []string{"ask --cancel label", "ask the admin to open it", "not asked for this way yet"} {
		if strings.Contains(page, gone) {
			t.Errorf("the page still holds %q", gone)
		}
	}
}
