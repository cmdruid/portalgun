package notify

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// script writes an executable shell script in a private directory.
func script(t *testing.T, body string) string {
	t.Helper()
	dir := filepath.Join(testutil.PrivateDir(t), "bin")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "notify")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// Proves SPEC §8: a notify command gets its data on standard input, never
// on a command line, and nothing from the environment.
func TestRunGivesLinesOnStandardInput(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	t.Setenv("PORTALGUN_TEST_SECRET", "x")
	p := script(t, `{ echo "args=$#"; echo "env=$PORTALGUN_TEST_SECRET"; cat; } > `+out)
	lines := []string{"first", "second \x1b[31mred\x00\n third", strings.Repeat("a", 2*MaxLine)}
	if err := Run(context.Background(), p, lines, 0); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := "args=0\nenv=\nfirst\nsecond [31mred third\n" + strings.Repeat("a", MaxLine) + "\n"
	if string(got) != want {
		t.Fatalf("the program saw %q, want %q", got, want)
	}
}

func TestCheck(t *testing.T) {
	good := script(t, "exit 0")
	open := script(t, "exit 0")
	if err := os.Chmod(open, 0o722); err != nil {
		t.Fatal(err)
	}
	openDir := script(t, "exit 0")
	if err := os.Chmod(filepath.Dir(openDir), 0o777); err != nil {
		t.Fatal(err)
	}
	notExec := script(t, "exit 0")
	if err := os.Chmod(notExec, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(good), "link")
	if err := os.Symlink(open, link); err != nil {
		t.Fatal(err)
	}
	goodLink := filepath.Join(filepath.Dir(good), "good-link")
	if err := os.Symlink(good, goodLink); err != nil {
		t.Fatal(err)
	}
	// A private directory holding a good program, two levels below a
	// directory that others can write and that has no sticky bit.
	loose := filepath.Join(testutil.PrivateDir(t), "loose")
	if err := os.MkdirAll(filepath.Join(loose, "mid", "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	below := filepath.Join(loose, "mid", "bin", "notify")
	if err := os.WriteFile(below, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o777); err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name string
		path string
		ok   bool
	}{
		// Proves SPEC §9: the notify command is a file owned by root or by the account that runs it, writable by nobody else.
		{"a private script", good, true},
		{"a file others can write", open, false},
		{"a file in a directory others can write", openDir, false},
		{"a link to a file others can write", link, false},
		// Proves SPEC §9: a program reached through a link is refused, since whoever can change the link chooses what runs.
		{"a link to a good program", goodLink, false},
		// Proves SPEC §9: every directory above the program must be one nobody else can write.
		{"a good program below a directory others can write", below, false},
		{"a file that cannot be run", notExec, false},
		{"a directory", filepath.Dir(good), false},
		{"a path that is not absolute", "notify", false},
		{"a path with a step back in it", filepath.Dir(good) + "/../bin/notify", false},
		{"nothing there", filepath.Join(filepath.Dir(good), "absent"), false},
		{"the empty path", "", false},
	}
	for _, r := range rows {
		err := Check(r.path)
		if r.ok && err != nil || !r.ok && !errors.Is(err, ErrProgram) {
			t.Errorf("%s: got %v", r.name, err)
		}
	}
	// A program that fails the check is never run.
	if err := Run(context.Background(), open, nil, 0); !errors.Is(err, ErrProgram) {
		t.Errorf("Run of a file others can write: %v", err)
	}
}

// Proves SPEC §9: the notify command is stopped when it runs too long, and
// a failure of the command is reported.
func TestRunEnds(t *testing.T) {
	if err := Run(context.Background(), script(t, "exit 3"), nil, 0); !errors.Is(err, ErrRun) {
		t.Errorf("a failing program: %v", err)
	}
	start := time.Now()
	err := Run(context.Background(), script(t, "exec sleep 60"), nil, 50*time.Millisecond)
	if !errors.Is(err, ErrRun) {
		t.Errorf("a program that runs too long: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("the program was not stopped in time")
	}
}

// Proves SPEC §9: the program is given at most MaxLines lines; of more, the
// last line given says how many were left out, so a cut is never silent.
func TestInputSaysWhatWasLeftOut(t *testing.T) {
	lines := make([]string, MaxLines)
	for i := range lines {
		lines[i] = "x"
	}
	if got := string(input(lines)); got != strings.Repeat("x\n", MaxLines) {
		t.Fatal("MaxLines lines were not given whole")
	}
	lines = append(lines, "y", "z")
	got := strings.Split(strings.TrimSuffix(string(input(lines)), "\n"), "\n")
	if len(got) != MaxLines || got[MaxLines-2] != "x" || got[MaxLines-1] != "3 more lines were left out" {
		t.Fatalf("%d lines, the last two %q", len(got), got[len(got)-2:])
	}
}
