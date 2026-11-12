// Command portalgun is the admin program (SPEC §9).
package main

import (
	"os"

	"github.com/cmdruid/portalgun/internal/admin"
)

func main() {
	os.Exit(admin.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
