package admin

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// openPTY opens a pseudo-terminal: its controlling side, which a test types
// into and reads the echo from, and its terminal side, which stands for
// standard input. Both are closed when the test ends.
func openPTY(t *testing.T) (ctl, term *os.File) {
	t.Helper()
	ctl, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal can be opened here (%v): the terminal's echo is not tested", err)
	}
	t.Cleanup(func() { ctl.Close() })
	if err := unix.IoctlSetPointerInt(int(ctl.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(int(ctl.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	term, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { term.Close() })
	return ctl, term
}

// echoOn reports whether the terminal f echoes what is typed.
func echoOn(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return tio.Lflag&unix.ECHO != 0
}

// readUntil reads from the controlling side until what it read holds want,
// and returns all of it.
func readUntil(t *testing.T, ctl *os.File, want string) string {
	t.Helper()
	var got []byte
	buf := make([]byte, 256)
	for !bytes.Contains(got, []byte(want)) {
		n, err := ctl.Read(buf)
		if err != nil {
			t.Fatalf("after %q: %v", got, err)
		}
		got = append(got, buf[:n]...)
	}
	return string(got)
}

// Proves SPEC §6 ("Proposed for phase O"): standard input is taken for a terminal only when it is one (TCGETS succeeds): a pseudo-terminal is, a pipe, a file and a reader are not.
func TestTerminalOf(t *testing.T) {
	_, term := openPTY(t)
	if terminalOf(term) == nil {
		t.Fatal("a pseudo-terminal is not taken for a terminal")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if terminalOf(r) != nil || terminalOf(strings.NewReader("x")) != nil {
		t.Fatal("something that is not a terminal is taken for one")
	}
	f, err := os.Open(keyFile(t, appKey, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if terminalOf(f) != nil {
		t.Fatal("a file is taken for a terminal")
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the prompt of `key add` reads one line from a real terminal with echo turned off, so that the key typed is never echoed, and puts the terminal's settings back after the line; when the command is interrupted while it waits (its context ends), it returns at once with the settings put back.
func TestTerminalEcho(t *testing.T) {
	ctl, term := openPTY(t)
	if !echoOn(t, term) {
		t.Fatal("a new pseudo-terminal does not echo")
	}
	type line struct {
		b   []byte
		err error
	}
	done := make(chan line, 1)
	go func() {
		b, err := tty{f: term}.ReadHidden(context.Background(), maxKeyInput+1)
		done <- line{b, err}
	}()
	testutil.Eventually(t, 10*time.Second, "echo turned off", func() bool { return !echoOn(t, term) })
	if _, err := ctl.Write([]byte(appKey + "\n")); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || string(got.b) != appKey+"\n" {
		t.Fatalf("%q %v", got.b, got.err)
	}
	if !echoOn(t, term) {
		t.Fatal("echo is not put back after the line")
	}
	// Echo is on again: what is typed now comes back, and nothing of the key came before it.
	if _, err := ctl.Write([]byte("marker\n")); err != nil {
		t.Fatal(err)
	}
	if seen := readUntil(t, ctl, "marker"); strings.Contains(seen, appKey) || strings.Contains(seen, appKey[:8]) {
		t.Fatalf("the key was echoed: %q", seen)
	}

	// An interrupt while it waits.
	_, term2 := openPTY(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		b, err := tty{f: term2}.ReadHidden(ctx, maxKeyInput+1)
		done <- line{b, err}
	}()
	testutil.Eventually(t, 10*time.Second, "echo turned off", func() bool { return !echoOn(t, term2) })
	cancel()
	got = <-done
	if got.err == nil || got.b != nil {
		t.Fatalf("%q %v", got.b, got.err)
	}
	if !echoOn(t, term2) {
		t.Fatal("echo is not put back after an interrupt")
	}
}

// termiosOf is the terminal f's settings.
func termiosOf(t *testing.T, f *os.File) unix.Termios {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	return *tio
}

// hiddenFrom is the settings ReadHidden is to set from orig: echo off,
// canonical mode with signals, and no quit or suspend character.
func hiddenFrom(orig unix.Termios) unix.Termios {
	h := orig
	h.Lflag &^= unix.ECHO
	h.Lflag |= unix.ICANON | unix.ISIG
	h.Cc[unix.VQUIT] = 0
	h.Cc[unix.VSUSP] = 0
	return h
}

// Proves SPEC §6 ("Proposed for phase O"): while the prompt of `key add` waits, the terminal's quit and suspend characters are disabled as well as its echo, and nothing else of its settings changes; the quit character typed is input, so the program is not ended and the key is refused as not valid, nothing is kept, and the settings are put back exactly as they were.
func TestPromptQuitCharIsInput(t *testing.T) {
	f := credFixture(t)
	ctl, term := openPTY(t)
	orig := termiosOf(t, term)
	if orig.Cc[unix.VQUIT] != 0x1c || orig.Cc[unix.VSUSP] != 0x1a {
		t.Fatalf("a new pseudo-terminal's quit and suspend characters are %#x and %#x, not the usual ones", orig.Cc[unix.VQUIT], orig.Cc[unix.VSUSP])
	}
	f.term = tty{f: term}
	done := make(chan result, 1)
	go func() { done <- f.run("key", "add", "k.example.test") }()
	testutil.Eventually(t, 10*time.Second, "echo turned off", func() bool { return !echoOn(t, term) })
	if got := termiosOf(t, term); got != hiddenFrom(orig) {
		t.Fatalf("while waiting the settings are %+v, want %+v", got, hiddenFrom(orig))
	}
	if _, err := ctl.Write([]byte(appKey[:20] + "\x1c" + appKey[20:] + "\n")); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.code != exitFail || r.out != "" || r.err != msgKeyPrompt+"\nportalgun: "+msgKeyForm+"\n" {
		t.Fatalf("%d %q %q", r.code, r.out, r.err)
	}
	if got := termiosOf(t, term); got != orig {
		t.Fatalf("the settings are not put back: %+v, want %+v", got, orig)
	}
	if cs := f.creds("b1"); len(cs) != 0 {
		t.Fatalf("kept %+v", cs)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): the prompt of `key add` puts the terminal's settings back exactly as they were, its quit and suspend characters with its echo, after a failed read and when it is interrupted while it waits.
func TestPromptRestoresOnFailure(t *testing.T) {
	type line struct {
		b   []byte
		err error
	}
	done := make(chan line, 1)

	// A failed read: the terminal opened without blocking, which Go then
	// reads through its poller, so that a read deadline already past fails
	// the read that waits.
	_, term := openPTY(t)
	orig := termiosOf(t, term)
	nb, err := os.OpenFile(term.Name(), os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer nb.Close()
	go func() {
		b, err := tty{f: nb}.ReadHidden(context.Background(), maxKeyInput+1)
		done <- line{b, err}
	}()
	testutil.Eventually(t, 10*time.Second, "echo turned off", func() bool { return !echoOn(t, term) })
	if got := termiosOf(t, term); got != hiddenFrom(orig) {
		t.Fatalf("a read error: while waiting %+v", got)
	}
	if err := nb.SetReadDeadline(time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.err == nil || got.b != nil {
		t.Fatalf("a read error: %q %v", got.b, got.err)
	}
	if after := termiosOf(t, term); after != orig {
		t.Fatalf("a read error: the settings are not put back: %+v, want %+v", after, orig)
	}

	// An interrupt while it waits.
	_, term = openPTY(t)
	orig = termiosOf(t, term)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		b, err := tty{f: term}.ReadHidden(ctx, maxKeyInput+1)
		done <- line{b, err}
	}()
	testutil.Eventually(t, 10*time.Second, "echo turned off", func() bool { return !echoOn(t, term) })
	if got := termiosOf(t, term); got != hiddenFrom(orig) {
		t.Fatalf("an interrupt: while waiting %+v", got)
	}
	cancel()
	got := <-done
	if got.err == nil || got.b != nil {
		t.Fatalf("an interrupt: %q %v", got.b, got.err)
	}
	if after := termiosOf(t, term); after != orig {
		t.Fatalf("an interrupt: the settings are not put back: %+v, want %+v", after, orig)
	}
}

// Proves SPEC §6 ("Proposed for phase O"): a hang-up while the prompt of `key add` waits (SIGHUP, as when the terminal is closed) is caught: the program ends the command with the terminal's settings put back exactly, and keeps nothing.
func TestPromptHangUp(t *testing.T) {
	f := credFixture(t)
	_, term := openPTY(t)
	orig := termiosOf(t, term)
	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- Main([]string{"--dir", f.dir, "key", "add", "k.example.test"}, term, &out, &errb) }()
	testutil.Eventually(t, 10*time.Second, "echo turned off", func() bool { return !echoOn(t, term) })
	if err := unix.Kill(os.Getpid(), unix.SIGHUP); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != exitFail || out.String() != "" || errb.String() != msgKeyPrompt+"\nportalgun: "+msgKeyUnread+"\n" {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
	if got := termiosOf(t, term); got != orig {
		t.Fatalf("the settings are not put back: %+v, want %+v", got, orig)
	}
	if cs := f.creds("b1"); len(cs) != 0 {
		t.Fatalf("kept %+v", cs)
	}
}

// Proves SPEC §9 ("Proposed for phase P"): the pasted line of `machine add` and `machine issuer-account` is read from a real terminal with echo left on, so that what is typed is seen, and a key's prompt stays hidden (D-2a).
func TestTerminalReadLineEchoes(t *testing.T) {
	ctl, term := openPTY(t)
	type line struct {
		b   []byte
		err error
	}
	done := make(chan line, 1)
	go func() {
		b, err := tty{f: term}.ReadLine(context.Background(), maxPastedLine+3)
		done <- line{b, err}
	}()
	if _, err := ctl.Write([]byte("pasted-line\n")); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil || string(got.b) != "pasted-line\n" {
		t.Fatalf("%q %v", got.b, got.err)
	}
	if seen := readUntil(t, ctl, "pasted-line"); !strings.Contains(seen, "pasted-line") {
		t.Fatalf("what was typed was not echoed: %q", seen)
	}
	if !echoOn(t, term) {
		t.Fatal("echo is off")
	}
}
