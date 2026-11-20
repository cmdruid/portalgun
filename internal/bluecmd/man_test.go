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
	if len(commands) < 3 {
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
	if len(forms) < 4 {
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
// paths, and the window of its credentials (SPEC §6, "Proposed for phase
// N").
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
		"credentials_until",
		"FOR SERVICES BEHIND A RESTRICTED PORTAL",
		"FOR SITES BEHIND AN OPEN PORTAL",
		"frame-ancestors 'self'",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the page of portal-blue says
// what a service behind a restricted portal receives from a key's request
// (X-Portalgun-Key; Authorization for a key the application added and not
// for one portalgun generated; X-Portalgun-Key trustworthy only on a
// socket), how a key travels, the 401's scheme, the admin's commands as the
// specification names them, and the refusal of a state directory of another
// version; and holds none of the path keys, key payloads or access words of
// before.
func TestManPageHoldsBearerKeys(t *testing.T) {
	page := manText(t, "portal-blue.1")
	for _, want := range []string{
		"FOR PROGRAMS WITH A KEY",
		"X-Portalgun-Key",
		"Authorization: Bearer key",
		"WWW-Authenticate: Bearer",
		"key add",
		"key generate",
		"link generate",
		"--open",
		"--restricted",
		"trusted only on a socket",
		"another version of portalgun",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
	for _, gone := range []string{"link+key", "BEHIND A KEY PORTAL", "first segment", "key's payload", "PUBLIC PORTAL", ".B public"} {
		if strings.Contains(page, gone) {
			t.Errorf("the page still holds %q", gone)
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
// added, by the words on its line.
func TestManPageHoldsWhatWildcardsAdded(t *testing.T) {
	page := manText(t, "portal-blue.1")
	for _, want := range []string{"certificate name"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
	// Proves SPEC §6 ("Proposed for phase N"): the owner alarms of the shared directory of sockets are gone from the page with the program.
	for _, gone := range []string{"owner taken", "owner unknown", "portal-blue-sockets", "protected_symlinks"} {
		if strings.Contains(page, gone) {
			t.Errorf("the page still holds %q", gone)
		}
	}
	// Proves SPEC §6 ("Proposed for phase N"): the page gives every word of a socket's walk and connection.
	for _, want := range []string{
		"blue's own directory", "missing", "not reachable", "symbolic link", "not a directory", "failed",
		"not a socket", "owned by root", "owned by portal-blue", "directory owner", "directory writable",
		"nothing listening", "timed out", "/proc/self/fd",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not hold %q", want)
		}
	}
}

// usageLine is the full forms of every command, one after the other: what
// the man page's SYNOPSIS must hold. Its lines after the first are
// indented as the first line's continuation.
const usageLine = "usage: " + formsSetup + "\n" +
	"       " + formsIssuer + "\n" +
	"       " + formsRun + "\n" +
	"       " + formsCheck + "\n" +
	"       " + formsHelp

// Proves SPEC §9 ("Proposed for phase P"): the manual page documents run's own exit status for the refusal of an unconfined host, the log line of the self-test and what the alarm program can reach, and the unit does not restart that status (D-14, D-15).
func TestManNamesTheUnconfinedRefusal(t *testing.T) {
	man := manText(t, "portal-blue.1")
	for _, want := range []string{
		"exits 3",
		"network confinement: confined (start-up test)",
		"network confinement: not confined; running because the machine was set up with --allow-unconfined",
		"reaches only the gateway's address",
	} {
		if !strings.Contains(man, want) {
			t.Errorf("man/portal-blue.1 lacks %q", want)
		}
	}
	if exitUnconfined != 3 {
		t.Errorf("exitUnconfined = %d; the manual page and the unit say 3", exitUnconfined)
	}
}
