package bluecmd

import (
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/control"
)

// Proves SPEC §9 ("Proposed for phase L"): with no command, or an unknown
// one, the usage shows the commands in three groups, one line each and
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
	for _, group := range []string{"set-up, once", "every day", "upkeep"} {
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
	for _, c := range []string{"setup", "wildcard-issuer", "run", "portals", "ask", "key", "link", "map", "unmap", "help"} {
		r := runMain(t, "help", c)
		if r.code != 0 || r.stdout != "usage: "+formsOf(c)+"\n" || r.stderr != "" || formsOf(c) == "" {
			t.Errorf("help %s: exit %d, %q, %q", c, r.code, r.stdout, r.stderr)
		}
	}
	if !strings.Contains(formsOf("key"), "key revoke <portal> --all [--control <path>]") {
		t.Fatal("help key lacks the full forms")
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the old command words init,
// wildcard-authority, names and register are unknown commands, with no
// alias, and --socket is an unknown flag of every command that took it
// (L-20).
func TestOldWordsAreRefused(t *testing.T) {
	for _, args := range [][]string{
		{"init"}, {"init", "x", "--agree-tos"}, {"wildcard-authority", "--production", "--agree-tos"},
		{"names"}, {"register", "a.example.test", "--port", "8080", "--mode", "link"},
	} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || r.stderr != groupedUsage+"\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, r.code, r.stdout, r.stderr)
		}
	}
	id := "0123456789abcdef0123456789abcdef"
	for _, args := range [][]string{
		{"portals", "--socket", "x"},
		{"run", "--socket", "x"},
		{"ask", "--name", "a", "--to", "port:8080", "--access", "link", "--socket", "x"},
		{"key", "new", "wiki.example.test", "--socket", "x"},
		{"key", "list", "wiki.example.test", "--socket", "x"},
		{"key", "revoke", "wiki.example.test", id, "--socket", "x"},
		{"link", "new", "wiki.example.test", "--socket", "x"},
		{"link", "list", "wiki.example.test", "--socket", "x"},
		{"link", "revoke", "wiki.example.test", "--all", "--socket", "x"},
		{"map", "a.w.example.test", "20001", "--socket", "x"},
		{"unmap", "a.w.example.test", "--socket", "x"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		_ = path
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || !strings.HasPrefix(r.stderr, "usage: ") || len(got()) != 0 || strings.Contains(r.stderr, "--socket") {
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
		{[]string{"portals", "extra"}, "portals"},
		{[]string{"key"}, "key"},
		{[]string{"key", "frobnicate"}, "key"},
		{[]string{"link"}, "link"},
		{[]string{"link", "new"}, "link"},
		{[]string{"map"}, "map"},
		{[]string{"unmap"}, "unmap"},
		{[]string{"setup"}, "setup"},
		{[]string{"wildcard-issuer"}, "wildcard-issuer"},
		{[]string{"run", "extra"}, "run"},
		{[]string{"ask"}, "ask"},
	} {
		r := runMain(t, c.args...)
		if r.code != 2 || r.stdout != "" || r.stderr != "usage: "+formsOf(c.cmd)+"\n" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", c.args, r.code, r.stdout, r.stderr)
		}
	}
}
