// Command portal-blue is the private end of portalgun (SPEC §9): `setup`,
// `wildcard-issuer` and `run`.
package main

import (
	"os"

	"github.com/cmdruid/portalgun/internal/bluecmd"
)

func main() {
	os.Exit(bluecmd.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
