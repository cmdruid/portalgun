// Command portalgun is the admin's program for test worlds only (the smoke
// script): the same admin.MainOptions as cmd/portalgun, with the test
// authority's host, localhost, added to the table of known authorities a
// grant's authorities are taken from (admin.Options.KnownAuthority), which
// no flag, file or environment variable of the real program reaches. It is
// never built for an admin host.
package main

import (
	"os"

	"github.com/cmdruid/portalgun/internal/admin"
	"github.com/cmdruid/portalgun/internal/registry"
)

func main() {
	opts := admin.Options{KnownAuthority: func(host string) bool {
		return host == "localhost" || registry.KnownAuthorityHost(host)
	}}
	os.Exit(admin.MainOptions(opts, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
