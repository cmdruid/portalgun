package bluecmd

import (
	"io"

	"github.com/cmdruid/portalgun/internal/blue"
)

// cmdCheckState is `portal-blue check-state`: the version check that every
// command makes first (blue.CheckVersion), alone, for install-blue.sh to
// run as root on the real state directory before it installs anything. It
// opens config.json alone, read-only, without following a symbolic link and
// without waiting on a FIFO, refuses anything but a regular file of at most
// the configuration's size limit, and reads nothing else: it makes, opens,
// changes and removes nothing in the directory, so a file that the
// directory's account chose can neither hang it nor be changed by it. A
// directory with no configuration passes. It exits 0 when the
// configuration is of this version, and otherwise prints the one fixed
// sentence (another version, or a configuration that cannot be read) and
// exits 1.
func cmdCheckState(args []string, stderr io.Writer) int {
	fl := newFlags("check-state")
	stateDir := fl.String("state", DefaultState, "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return usageOf(stderr, "check-state")
	}
	abs, err := absPath(*stateDir)
	if err != nil {
		return fail(stderr, "the state directory cannot be used")
	}
	if err := blue.CheckVersion(abs, false); err != nil {
		return fail(stderr, message(err, "the configuration cannot be read"))
	}
	return exitOK
}
