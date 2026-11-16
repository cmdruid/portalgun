package bluecmd

import (
	"strings"
	"testing"
)

// Proves SPEC §9 ("Proposed for phase L"): with no command, or an unknown
// one, the usage shows the commands in two groups, one line each and
// without flags; it goes to standard error with exit 2 and repeats nothing
// (L-20, L-1).
func TestUsageIsGrouped(t *testing.T) {
	for _, args := range [][]string{nil, {"SECRET-command"}, {"help", "SECRET-command"}, {"help", "key", "new"}} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || r.stderr != groupedUsage+"\n" || strings.Contains(r.stderr, "SECRET") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, r.code, r.stdout, r.stderr)
		}
	}
	last := -1
	for _, group := range []string{"set-up, once", "upkeep"} {
		i := strings.Index(groupedUsage, "\n"+group+"\n")
		if i <= last {
			t.Fatalf("the group %q is missing or out of order", group)
		}
		last = i
	}
	if strings.Contains(groupedUsage, "--") {
		t.Fatal("the grouped usage shows flags")
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `help` prints the grouped usage
// and `help <command>` the command's full forms, to standard output with
// exit 0 (L-20, L-16).
func TestHelp(t *testing.T) {
	r := runMain(t, "help")
	if r.code != 0 || r.stdout != groupedUsage+"\n" || r.stderr != "" {
		t.Fatalf("help: exit %d, %q, %q", r.code, r.stdout, r.stderr)
	}
	for _, c := range []string{"setup", "wildcard-issuer", "run", "help"} {
		r := runMain(t, "help", c)
		if r.code != 0 || r.stdout != "usage: "+formsOf(c)+"\n" || r.stderr != "" || formsOf(c) == "" {
			t.Errorf("help %s: exit %d, %q, %q", c, r.code, r.stdout, r.stderr)
		}
	}
	for _, c := range []string{"key", "link", "portals"} {
		if r := runMain(t, "help", c); r.code != 2 || r.stdout != "" || r.stderr != groupedUsage+"\n" {
			t.Errorf("help %s: exit %d, %q, %q", c, r.code, r.stdout, r.stderr)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the old command words init,
// wildcard-authority, names, register, map and unmap are unknown commands, with no
// alias, and --socket is an unknown flag of every command that took it
// (L-20). Proves SPEC §6 ("Proposed for phase N"): key and link, whose keys
// and links the admin now makes, are unknown commands too.
func TestOldWordsAreRefused(t *testing.T) {
	id := "0123456789abcdef0123456789abcdef"
	for _, args := range [][]string{
		{"init"}, {"init", "x", "--agree-tos"}, {"wildcard-authority", "--production", "--agree-tos"},
		{"names"}, {"portals"}, {"portals", "--control", "x"}, {"register", "a.example.test", "--port", "8080", "--mode", "link"},
		{"map", "a.w.example.test", "20001"}, {"unmap", "a.w.example.test"},
		{"key"}, {"key", "new", "wiki.example.test"}, {"key", "list", "wiki.example.test"},
		{"key", "revoke", "wiki.example.test", id}, {"key", "revoke", "wiki.example.test", "--all"},
		{"link"}, {"link", "new", "wiki.example.test"}, {"link", "list", "wiki.example.test"},
		{"link", "revoke", "wiki.example.test", id}, {"link", "revoke", "wiki.example.test", "--all"},
	} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || r.stderr != groupedUsage+"\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, r.code, r.stdout, r.stderr)
		}
	}
	for _, args := range [][]string{
		{"run", "--socket", "x"},
		{"run", "--control", "x"},
	} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || !strings.HasPrefix(r.stderr, "usage: ") || strings.Contains(r.stderr, "--socket") || strings.Contains(r.stderr, "--control") {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, r.code, r.stdout, r.stderr)
		}
	}
}

// Proves SPEC §9 ("Proposed for phase L"): a command's own usage error
// shows that command's full forms, not the whole program's (L-20, L-1).
func TestUsageErrorShowsTheCommandsForms(t *testing.T) {
	for _, c := range []struct {
		args []string
		cmd  string
	}{
		{[]string{"setup"}, "setup"},
		{[]string{"wildcard-issuer"}, "wildcard-issuer"},
		{[]string{"run", "extra"}, "run"},
	} {
		r := runMain(t, c.args...)
		if r.code != 2 || r.stdout != "" || r.stderr != "usage: "+formsOf(c.cmd)+"\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", c.args, r.code, r.stdout, r.stderr)
		}
	}
}
