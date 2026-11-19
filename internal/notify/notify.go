// Package notify runs the one program an operator has named for telling
// them something needs attention: the admin's notify command and a blue
// machine's alarm command (SPEC §4, §8, §9).
//
// The program is named on a command line that only root can write. This
// package still checks, each time, that nobody else could have put the
// program there, and gives it nothing but lines of plain text on standard
// input: no arguments, no environment, nothing on a command line.
package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

const (
	// DefaultTimeout is how long the program may run.
	DefaultTimeout = 30 * time.Second
	// MaxLine is the longest line given to the program, in bytes.
	MaxLine = 500
	// MaxLines is the most lines given in one run.
	MaxLines = 1000
)

var (
	// ErrProgram: the program is not an absolute path to an executable file
	// that belongs to root or to this account, in a directory that belongs
	// to one of them, with neither writable by anyone else.
	ErrProgram = errors.New("notify: the program named is not one only root or this account could have put there")
	// ErrRun: the program could not be started, ended with an error, or
	// was stopped for running too long.
	ErrRun = errors.New("notify: the program did not run to a good end")
)

// Check reports whether program may be run: ErrProgram if not.
//
// The path must be absolute and clean and contain no symbolic link, so that
// what is checked is what is run; the file must be a regular, executable
// file; and the file and every directory above it, up to the root, must be
// such that nobody but root and this account could have put something else
// in its place.
func Check(program string) error {
	if !filepath.IsAbs(program) || filepath.Clean(program) != program {
		return ErrProgram
	}
	// A link anywhere on the way lets whoever can change the link choose
	// the program, or change it between this check and the run.
	if real, err := filepath.EvalSymlinks(program); err != nil || real != program {
		return ErrProgram
	}
	file, err := os.Lstat(program)
	if err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0o111 == 0 || !private(file) {
		return ErrProgram
	}
	for dir := filepath.Dir(program); ; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() || !(private(info) || stickyRoot(info)) {
			return ErrProgram
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// private reports whether a file belongs to root or to this account and
// only its owner can write it.
func private(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	if st.Uid != 0 && st.Uid != uint32(os.Geteuid()) {
		return false
	}
	return info.Mode().Perm()&0o022 == 0
}

// stickyRoot reports whether a directory is root's and has the sticky bit,
// as /tmp has: anyone may make an entry there, but only its owner may rename
// or remove it, so the next step down the path is safe if it is private.
func stickyRoot(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && info.Mode()&os.ModeSticky != 0
}

// Clean makes a line fit to give to the program or to show: everything but
// printable ASCII is removed and the rest is cut to MaxLine bytes.
func Clean(line string) string {
	out := make([]byte, 0, len(line))
	for i := 0; i < len(line) && len(out) < MaxLine; i++ {
		if c := line[i]; c >= 0x20 && c <= 0x7e {
			out = append(out, c)
		}
	}
	return string(out)
}

// msgMore is the last line given when lines are left out: %d is how many.
const msgMore = "%d more lines were left out"

// input is what the program reads: the lines, one to a line, each made fit
// by Clean. Of more than MaxLines, the first MaxLines-1 are given and a
// last line (msgMore) says how many more were left out: a cut is never
// silent.
func input(lines []string) []byte {
	more := 0
	if len(lines) > MaxLines {
		more = len(lines) - (MaxLines - 1)
		lines = lines[:MaxLines-1]
	}
	var in bytes.Buffer
	for _, l := range lines {
		in.WriteString(Clean(l))
		in.WriteByte('\n')
	}
	if more > 0 {
		fmt.Fprintf(&in, msgMore+"\n", more)
	}
	return in.Bytes()
}

// Run checks program (Check) and runs it with the lines on its standard
// input, as input gives them: at most MaxLines, the last saying how many
// more were left out. It
// has no arguments, an empty environment, and nowhere to write. It is
// stopped when timeout has passed (DefaultTimeout if zero) or ctx ends.
func Run(ctx context.Context, program string, lines []string, timeout time.Duration) error {
	if err := Check(program); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	in := bytes.NewReader(input(lines))
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program)
	cmd.Args = []string{program}
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = in
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	// A child that keeps the pipes open after the program is stopped must
	// not keep Run waiting.
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return ErrRun
	}
	return nil
}
