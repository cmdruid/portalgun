package push

import "errors"

// ErrCommand is returned for any command line the locked account does not
// run. Its text is fixed and holds none of the line.
var ErrCommand = errors.New("push: command refused")

// Command is a command the locked account runs.
type Command struct {
	// Name is the command's one word.
	Name string
}

// CommandPush is the word of the one command there is: the file to push
// arrives on standard input.
const CommandPush = "push"

// ParseCommand reads the command line SSH recorded for the locked account
// (SSH_ORIGINAL_COMMAND). It accepts exactly the bytes of one of the commands'
// words: no space before, after or inside, no argument, no other word, no
// line break. Today that is the four bytes "push". Anything else, the empty
// line included, gives ErrCommand. The input is hostile and is never
// repeated.
func ParseCommand(original string) (Command, error) {
	// The table of commands. Each new one is another case.
	switch original {
	case CommandPush:
		return Command{Name: CommandPush}, nil
	}
	return Command{}, ErrCommand
}
