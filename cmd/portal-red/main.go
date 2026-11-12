// Command portal-red is the public host's program: init, run and receive.
package main

import (
	"os"

	"github.com/cmdruid/portalgun/internal/redcmd"
)

func main() {
	os.Exit(redcmd.Main(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}
