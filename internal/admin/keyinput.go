package admin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/pairing"
)

// How `key add` reads the key an application made (SPEC §6, "Proposed for
// phase O", O-12): from --file, else from standard input when that is not a
// terminal, else from a prompt with echo turned off; never from the command
// line. The key goes nowhere but into its hash: no text here repeats it,
// and the buffers that held it are zeroed once it is hashed, and when the
// read fails or is cancelled. This is as far as it goes: the hash
// function's own block buffer, which holds the key's last bytes, is not
// ours to clear, nor are the terminal's and the kernel's buffers.

// maxKeyInput is the most bytes of input a key may come in: one more is
// read, and refused.
const maxKeyInput = 4096

// The fixed texts of reading a key. None repeats the input.
const (
	msgKeyForm      = "refused: a key is 32 to 512 bytes, each from 0x21 to 0x7E (visible ASCII, no space), on one line"
	msgKeyLines     = "refused: the input holds more than the key's one line; give the key alone, with at most one line ending"
	msgKeyUnread    = "refused: the key could not be read"
	msgKeyFileOpen  = "refused: --file cannot be opened"
	msgKeyFileLink  = "refused: --file is a symbolic link; give the file itself"
	msgKeyFileKind  = "refused: --file is not a regular file"
	msgKeyFileOwner = "refused: --file is not owned by the account running portalgun"
	msgKeyFileMode  = "refused: --file may be read or written by others than its owner; make it mode 0600 or 0400"
	msgKeyPrompt    = "key (not shown): "
)

// Terminal is standard input when it is a terminal: `key add` prompts
// there with echo turned off. It is a seam, so that a test can stand in for
// a terminal.
type Terminal interface {
	// ReadHidden turns echo off, reads one line of at most limit bytes,
	// and turns echo back on before it returns, also when ctx ends first.
	ReadHidden(ctx context.Context, limit int) ([]byte, error)
	// ReadLine reads one line of at most limit bytes with the terminal as
	// it is, echo on, so that what is pasted is seen: for `machine add`
	// and `machine issuer-account`, whose lines are not secrets.
	ReadLine(ctx context.Context, limit int) ([]byte, error)
}

// keyOfInput judges the input a key came in and returns the key's bytes,
// which are in, or the fixed refusal (SPEC §6, "Proposed for phase O",
// O-12): exactly one line ending, \n or \r\n, is removed from the end;
// anything after the first line ending is refused, and so is input of more
// than maxKeyInput bytes. Whether the bytes left are a key (key.ValidKeyBytes) is
// judged by key.HashOfBytes. It is pure.
func keyOfInput(in []byte) ([]byte, string) {
	if len(in) > maxKeyInput {
		return nil, msgKeyForm
	}
	i := bytes.IndexByte(in, '\n')
	if i < 0 {
		return in, ""
	}
	if i != len(in)-1 {
		return nil, msgKeyLines
	}
	line := in[:i]
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	return line, ""
}

// keyFileWhy judges the file --file names by the status of its open
// descriptor, never its path: a regular file, owned by the effective user
// euid, with no group or other bits. It returns the fixed refusal, or "".
// It is pure.
func keyFileWhy(st unix.Stat_t, euid int) string {
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return msgKeyFileKind
	case int64(st.Uid) != int64(euid):
		return msgKeyFileOwner
	case st.Mode&0o077 != 0:
		return msgKeyFileMode
	}
	return ""
}

// readKeyInput reads the input of `key add`, up to maxKeyInput+1 bytes:
// from the file path when it is not "", else from the terminal, else from
// standard input. It returns the bytes read, which the caller zeroes, or the
// fixed refusal.
func (r *runner) readKeyInput(path string) ([]byte, string) {
	switch {
	case path != "":
		return readKeyFile(path)
	case r.env.Terminal != nil:
		r.env.Stderr.Write([]byte(msgKeyPrompt))
		in, err := r.env.Terminal.ReadHidden(r.ctx, maxKeyInput+1)
		r.env.Stderr.Write([]byte("\n"))
		if err != nil {
			clear(in)
			return nil, msgKeyUnread
		}
		return in, ""
	case r.env.Stdin == nil:
		return nil, msgKeyForm
	}
	return readUpTo(r.env.Stdin)
}

// readKeyFile opens path with O_NOFOLLOW and O_NONBLOCK, so that neither a
// symbolic link nor a FIFO is followed or waited on, judges the open
// descriptor (keyFileWhy), and reads from that same descriptor: a file
// swapped between the judging and the reading is not read.
func readKeyFile(path string) ([]byte, string) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	switch {
	case errors.Is(err, unix.ELOOP):
		return nil, msgKeyFileLink
	case err != nil:
		return nil, msgKeyFileOpen
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, msgKeyFileOpen
	}
	if why := keyFileWhy(st, unix.Geteuid()); why != "" {
		return nil, why
	}
	return readUpTo(fdReader(fd))
}

// readUpTo reads from in until its end, or maxKeyInput+1 bytes.
func readUpTo(in io.Reader) ([]byte, string) {
	return readUpToN(in, maxKeyInput+1)
}

// readUpToN reads from in until its end, or n bytes.
func readUpToN(in io.Reader, n int) ([]byte, string) {
	buf := make([]byte, n)
	m, err := io.ReadFull(in, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		clear(buf)
		return nil, msgKeyUnread
	}
	return buf[:m], ""
}

// How `machine add` reads the pairing string and `machine issuer-account`
// the account line (SPEC §9, "Proposed for phase P", D-2a): never from the
// command line, so that the shell never runs first on text another machine
// wrote; from standard input when it is not a terminal, else from a prompt,
// as `key add` reads a key. Neither line is secret; the prompt is the key's
// all the same, with echo off, so that one path reads a terminal.

// maxPastedLine is the longest pasted line, its line ending left out: the
// longest the pairing parsers read (pairing.MaxLength). One byte more than
// the line, its ending and one more byte is read, and refused.
const maxPastedLine = pairing.MaxLength

// pasted is what one of the two commands reads: the words the refusals and
// the prompt name it by.
type pasted struct {
	prompt, empty, lines, unread string
}

var (
	pastedPair = pasted{
		prompt: "pairing string (paste it, then Enter): ",
		empty:  "refused: no pairing string was given: give it on standard input, the one line portal-blue setup printed",
		lines:  "refused: the input holds more than the pairing string's one line; give it alone, with at most one line ending",
		unread: "refused: the pairing string could not be read",
	}
	pastedAccount = pasted{
		prompt: "account line (paste it, then Enter): ",
		empty:  "refused: no account line was given: give it on standard input, the one line portal-blue wildcard-issuer printed",
		lines:  "refused: the input holds more than the account line's one line; give it alone, with at most one line ending",
		unread: "refused: the account line could not be read",
	}
)

// lineOfInput judges the input a pasted line came in and returns the line,
// or the fixed refusal of p (D-2a): exactly one line ending, \n or \r\n, is
// removed from the end; anything after the first line ending is refused, as
// is empty input. A line longer than maxPastedLine is returned as it is: the
// parser refuses it as not in the accepted spelling. It repeats nothing of
// the input. It is pure.
func lineOfInput(in []byte, p pasted) (string, string) {
	i := bytes.IndexByte(in, '\n')
	switch {
	case i >= 0 && i != len(in)-1:
		return "", p.lines
	case i >= 0:
		in = bytes.TrimSuffix(in[:i], []byte("\r"))
	}
	if len(in) == 0 {
		return "", p.empty
	}
	return string(in), ""
}

// readPasted reads the input of `machine add` or `machine issuer-account`, up
// to maxPastedLine+3 bytes: from the terminal, with p's prompt and echo on
// (a pairing string and an account line are not secrets, and a bad paste is
// to be seen), else from standard input. It returns the line or the fixed refusal.
func (r *runner) readPasted(p pasted) (string, string) {
	var in []byte
	switch {
	case r.env.Terminal != nil:
		r.env.Stderr.Write([]byte(p.prompt))
		b, err := r.env.Terminal.ReadLine(r.ctx, maxPastedLine+3)
		r.env.Stderr.Write([]byte("\n"))
		if err != nil {
			return "", p.unread
		}
		in = b
	case r.env.Stdin == nil:
		return "", p.empty
	default:
		b, why := readUpToN(r.env.Stdin, maxPastedLine+3)
		if why != "" {
			return "", p.unread
		}
		in = b
	}
	return lineOfInput(in, p)
}

// fdReader reads a descriptor with read(2).
type fdReader int

func (f fdReader) Read(p []byte) (int, error) {
	for {
		n, err := unix.Read(int(f), p)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return 0, err
		case n == 0 && len(p) > 0:
			return 0, io.EOF
		}
		return n, nil
	}
}

// tty is standard input when it is a terminal.
type tty struct{ f *os.File }

// terminalOf returns in as a Terminal if it is a terminal, which is when
// the TCGETS request succeeds on it, and nil otherwise.
func terminalOf(in io.Reader) Terminal {
	f, ok := in.(*os.File)
	if !ok {
		return nil
	}
	if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err != nil {
		return nil
	}
	return tty{f: f}
}

// ReadHidden reads one line with echo turned off: it takes the terminal's
// settings with TCGETS, sets them again without ECHO (and in canonical
// mode, with signals, so that the line comes whole and an interrupt reaches
// the program), and puts the settings it took back with TCSETS when it
// returns: after the line, after a failed read, and when ctx ends first,
// as an interrupt, a termination or a hang-up makes Main's context end.
// The read then left waiting ends with the program.
//
// The quit and suspend characters (VQUIT, VSUSP) are disabled while it
// waits: SIGQUIT ends the program without the deferred restore, and
// SIGTSTP stops it with echo off, so either would leave the terminal not
// echoing. With them disabled, the bytes they stood for (0x1c and 0x1a,
// as usually set) are input, and refused as not a key.
func (t tty) ReadHidden(ctx context.Context, limit int) ([]byte, error) {
	fd := int(t.f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	hidden := *old
	hidden.Lflag &^= unix.ECHO
	hidden.Lflag |= unix.ICANON | unix.ISIG
	hidden.Cc[unix.VQUIT] = posixVDisable
	hidden.Cc[unix.VSUSP] = posixVDisable
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &hidden); err != nil {
		return nil, err
	}
	defer unix.IoctlSetTermios(fd, unix.TCSETS, old)
	return readLineCtx(ctx, t.f, limit)
}

// ReadLine reads one line with the terminal's settings as they are: the
// terminal echoes what is typed, and an interrupt ends the program as it
// always does.
func (t tty) ReadLine(ctx context.Context, limit int) ([]byte, error) {
	return readLineCtx(ctx, t.f, limit)
}

// readLineCtx reads one line from in as readLine does, and returns at once
// with ctx's error when ctx ends first.
func readLineCtx(ctx context.Context, in io.Reader, limit int) ([]byte, error) {
	type line struct {
		b   []byte
		err error
	}
	done := make(chan line, 1)
	go func() {
		b, err := readLine(in, limit)
		done <- line{b, err}
	}()
	select {
	case l := <-done:
		return l.b, l.err
	case <-ctx.Done():
		// The read still waiting may yet return a line: its buffer is
		// cleared when it does.
		go func() { clear((<-done).b) }()
		return nil, ctx.Err()
	}
}

// posixVDisable is _POSIX_VDISABLE on Linux: a control character set to it
// is disabled.
const posixVDisable = 0

// readLine reads from in until a line ending, its end, or limit bytes.
func readLine(in io.Reader, limit int) ([]byte, error) {
	buf := make([]byte, limit)
	n := 0
	for n < limit {
		m, err := in.Read(buf[n:])
		n += m
		if bytes.IndexByte(buf[n-m:n], '\n') >= 0 || errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			clear(buf)
			return nil, err
		}
	}
	return buf[:n], nil
}
