// Command portal-blue is the machine's program for test worlds only (the
// smoke script): the same bluecmd.MainOptions as cmd/portal-blue, with the
// test hooks set that no flag, file or environment variable of the real
// program reaches. It is never built for a machine.
//
// Read here, by this test program alone:
//   - PORTALGUN_TEST_RELAY_PORT: the gateway's port 80 on loopback
//     (bluecmd.Options.RelayPort);
//   - PORTALGUN_TEST_AUTHORITY_PORT: the test authority's own port, carried
//     by the relay as 443 would be (bluecmd.Options.RelayTestPorts);
//   - PORTALGUN_TEST_PROBE: "confined", the start-up self-test's sends
//     refused as a unit that confines the network refuses them, or
//     "unconfined", sent as on a host that does not; no packet is sent
//     either way.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/cmdruid/portalgun/internal/bluecmd"
)

func port(name string) uint16 {
	p, err := strconv.ParseUint(os.Getenv(name), 10, 16)
	if err != nil || p == 0 {
		fmt.Fprintf(os.Stderr, "portal-blue (test): %s must be a port\n", name)
		os.Exit(2)
	}
	return uint16(p)
}

func main() {
	opts := bluecmd.Options{
		RelayPort:      port("PORTALGUN_TEST_RELAY_PORT"),
		RelayTestPorts: []uint16{port("PORTALGUN_TEST_AUTHORITY_PORT")},
	}
	switch os.Getenv("PORTALGUN_TEST_PROBE") {
	case "confined":
		opts.SendProbe = func(netip.AddrPort) error { return syscall.EPERM }
	case "unconfined":
		opts.SendProbe = func(netip.AddrPort) error { return nil }
	default:
		fmt.Fprintln(os.Stderr, "portal-blue (test): PORTALGUN_TEST_PROBE must be confined or unconfined")
		os.Exit(2)
	}
	// As bluecmd.Main: SIGINT and SIGTERM end run cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := bluecmd.MainOptions(ctx, opts, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
