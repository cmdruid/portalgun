// Command portal-blue is the private end of portalgun (SPEC §9): `init`,
// `run` and `names`.
package main

import (
	"os"

	"github.com/cmdruid/portalgun/internal/bluecmd"
)

func main() {
	os.Exit(bluecmd.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
