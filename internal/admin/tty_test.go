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
