package push

import (
	"crypto/sha256"
	"errors"

	"github.com/cmdruid/portalgun/internal/signed"
)

// ErrCommand is returned for any command line the locked account does not
// run. Its text is fixed and holds none of the line.
var ErrCommand = errors.New("push: command refused")

// Command is a command the locked account runs.
type Command struct {
	// Name is the command's first word.
	Name string
	// Expect is, for CommandPush, what the push replaces (SPEC §10, "a push
	// says what it replaces"): the hash of the statement the admin believes
	// red holds, ExpectNone or ExpectAny. It is empty for CommandStatus.
	Expect string
}

// The words of the commands. For CommandPush the file to push arrives on
// standard input; CommandStatus reads nothing and prints red's status
// document.
const (
	CommandPush   = "push"
	CommandStatus = "status"
)

// The words a push may name in place of a statement's hash. ExpectNone
// says red holds no statement; ExpectAny that the push replaces whatever red
// holds (`portalgun push --take-over`).
const (
	ExpectNone = "none"
	ExpectAny  = "any"
)

// ValidExpect reports whether s is what a push may name as the statement it
// replaces: exactly ExpectNone, exactly ExpectAny, or the hash of a
// statement as grant.Hash writes it (43 characters of base64url, in their
// one spelling, for 32 bytes). It is a pure function.
func ValidExpect(s string) bool {
	switch s {
	case ExpectNone, ExpectAny:
		return true
	}
	return validHash(s)
}

// Replaces reports whether a push that names expect (ValidExpect) may
// replace what red holds, held: the hash of the statement red holds, or ""
// for none (SPEC §10, "a push says what it replaces"). ExpectAny replaces
// anything; ExpectNone only nothing; a hash only that very statement. An
// expectation ValidExpect refuses replaces nothing. It is a pure function;
// red judges it before any other rule, and refuses with ReasonHeldDiffers.
func Replaces(expect, held string) bool {
	switch {
	case expect == ExpectAny:
		return true
	case expect == ExpectNone:
		return held == ""
	case validHash(expect):
		return expect == held
	}
	return false
}

// validHash reports whether s is a SHA-256 hash as signed.EncodeText writes
// it.
func validHash(s string) bool {
	if len(s) != 43 {
		return false
	}
	b, ok := signed.DecodeText(s)
	return ok && len(b) == sha256.Size
}

// ParseCommand reads the command line SSH recorded for the locked account
// (SSH_ORIGINAL_COMMAND). It accepts exactly two forms, and nothing around
// them: the bytes "status"; and the bytes "push", one space, and what the
// push replaces, which ValidExpect accepts ("push none", "push any", or
// "push " and a statement's 43-character hash). No other space, no other
// word, no line break; the bare word "push" is refused. Anything else, the
// empty line included, gives ErrCommand. The input is hostile and is never
// repeated.
func ParseCommand(original string) (Command, error) {
	// The table of commands. Each new one is another case.
	switch {
	case original == CommandStatus:
		return Command{Name: CommandStatus}, nil
	case len(original) > len(CommandPush)+1 &&
		original[:len(CommandPush)+1] == CommandPush+" " &&
		ValidExpect(original[len(CommandPush)+1:]):
		return Command{Name: CommandPush, Expect: original[len(CommandPush)+1:]}, nil
	}
	return Command{}, ErrCommand
}
