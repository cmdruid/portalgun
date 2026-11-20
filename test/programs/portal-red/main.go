// Command portal-red is the gateway's program for test worlds only (the
// smoke script and the browsers' suite): the same redcmd.Main as
// cmd/portal-red, with the relay's test hook set (red.RelayTest), which no
// flag, file or environment variable of the real program reaches. It is
// never built for a machine: the hook lets the relay reach an authority on
// loopback.
//
// PORTALGUN_TEST_AUTHORITY_PORT is the test authority's port on 127.0.0.1,
// the one port relayed: read here, by this test program alone.
package main

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"

	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/redcmd"
)

func main() {
	port, err := strconv.ParseUint(os.Getenv("PORTALGUN_TEST_AUTHORITY_PORT"), 10, 16)
	if err != nil || port == 0 {
		fmt.Fprintln(os.Stderr, "portal-red (test): PORTALGUN_TEST_AUTHORITY_PORT must be the test authority's port")
		os.Exit(2)
	}
	loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	opts := redcmd.Options{RelayTest: &red.RelayTest{
		Admit: func(a netip.Addr) bool { return a == loopback },
		Port:  uint16(port),
	}}
	os.Exit(redcmd.MainOptions(opts, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}
