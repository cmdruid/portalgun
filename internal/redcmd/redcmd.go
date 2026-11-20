// Package redcmd is the program portal-red (SPEC §9): `init`, which prepares
// red's state, and with --new-key replaces its tunnel key; `run`, the
// service; and `receive`, the command the locked account is locked to, which
// takes `push` with what the push replaces (`push none`, `push any` or `push`
// and a statement's hash) and `status`.
//
// Every argument and every byte on standard input is hostile or mistyped.
// Nothing this program prints repeats an argument, the content of a file or
// SSH_ORIGINAL_COMMAND: each message is a fixed line, and the standard
// flag package's own messages, which repeat the input, are discarded.
package redcmd

import (
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/red"
	"github.com/cmdruid/portalgun/internal/signed"
	statedir "github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// The places, where the command line gives none (SPEC §9).
const (
	DefaultState  = "/var/lib/portal-red"
	DefaultSpool  = "/var/spool/portal-red"
	DefaultListen = ":443"
	// DefaultListenHTTP is where port 80 is answered with a redirect. The
	// empty string turns it off.
	DefaultListenHTTP = ":80"
)

// The exit codes.
const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

const usage = `usage: portal-red init --zone <zone> --admin-key <key> [--state <dir>] [--new-key]
       portal-red run [--state <dir>] [--spool <dir>] [--listen <addr>] [--listen-http <addr>]
                      [--listen-dns <addr>]
       portal-red receive [--spool <dir>]
`

// sshOriginalCommand is the environment variable in which SSH records the
// command the client asked for.
const sshOriginalCommand = "SSH_ORIGINAL_COMMAND"

// Main runs portal-red with the arguments after the program's name, and
// returns its exit status. `run` stops cleanly on SIGINT and SIGTERM.
func Main(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := withSignals(context.Background())
	defer stop()
	return Run(ctx, args, getenv, stdin, stdout, stderr)
}

// withSignals returns a context that ends on SIGINT or SIGTERM.
func withSignals(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

// Run is Main with the context that stops `run`. Exit status: 0 for success
// (for `receive`: an answer was written), 1 for a failure, 2 for a command
// line it does not understand.
func Run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	return RunOptions(ctx, Options{}, args, getenv, stdin, stdout, stderr)
}

// Options are for test worlds only: the zero value is the program as
// installed, and no flag, file or environment variable of the program sets
// them.
type Options struct {
	// RelayTest is the relay's test hook (red.RelayTest), handed to red's
	// service by run; nil in every program.
	RelayTest *red.RelayTest
}

// MainOptions is Main with opts, for the test-only programs under test/.
func MainOptions(opts Options, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := withSignals(context.Background())
	defer stop()
	return RunOptions(ctx, opts, args, getenv, stdin, stdout, stderr)
}

// RunOptions is Run with opts.
func RunOptions(ctx context.Context, opts Options, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usageError(stderr)
	}
	rest := args[1:]
	switch args[0] {
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "run":
		return cmdRun(ctx, opts, rest, stderr)
	case "receive":
		return cmdReceive(ctx, rest, getenv, stdin, stdout, stderr)
	}
	return usageError(stderr)
}

func usageError(stderr io.Writer) int {
	_, _ = io.WriteString(stderr, usage)
	return exitUsage
}

func fail(stderr io.Writer, line string) int {
	_, _ = io.WriteString(stderr, "portal-red: "+line+"\n")
	return exitFail
}

// parse reads the flags of one command with the flag package's output
// discarded, and refuses stray arguments. It reports whether the command line
// is good.
func parse(name string, args []string, define func(fs *flag.FlagSet)) bool {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	define(fs)
	return fs.Parse(args) == nil && fs.NArg() == 0
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	var zoneText, adminText, stateDir string
	var newKey bool
	ok := parse("init", args, func(fs *flag.FlagSet) {
		fs.StringVar(&zoneText, "zone", "", "")
		fs.StringVar(&adminText, "admin-key", "", "")
		fs.StringVar(&stateDir, "state", DefaultState, "")
		fs.BoolVar(&newKey, "new-key", false, "")
	})
	if !ok || zoneText == "" || adminText == "" || stateDir == "" {
		return usageError(stderr)
	}
	zone, err := names.Parse(zoneText)
	if err != nil {
		return fail(stderr, "the zone is not a valid name")
	}
	admin, err := signed.ParsePublicKey(signed.ECDSAP256, adminText)
	if err != nil {
		return fail(stderr, "the admin key is not a valid ECDSA P-256 public key")
	}
	dir, err := statedir.Open(stateDir)
	if err != nil {
		return fail(stderr, "the state directory cannot be used")
	}
	initFn := red.Init
	if newKey {
		initFn = red.InitNewKey
	}
	pub, err := initFn(dir, zone, admin)
	switch {
	case errors.Is(err, red.ErrInitConflict):
		return fail(stderr, "the state directory was initialised with another zone or admin key")
	case err != nil:
		return fail(stderr, "init failed")
	}
	_, _ = io.WriteString(stdout, pub.String()+"\n")
	return exitOK
}

// runOptions are the flags of run.
type runOptions struct {
	stateDir, spool, listen, listenHTTP, listenDNS string
}

// runFlags defines run's flags in fs: the only way a command line reaches
// red's service. None reaches the relay's test hook (red.RelayTest).
func runFlags(fs *flag.FlagSet, o *runOptions) {
	fs.StringVar(&o.stateDir, "state", DefaultState, "")
	fs.StringVar(&o.spool, "spool", DefaultSpool, "")
	fs.StringVar(&o.listen, "listen", DefaultListen, "")
	fs.StringVar(&o.listenHTTP, "listen-http", DefaultListenHTTP, "")
	// No default: without it red answers no DNS (SPEC §8).
	fs.StringVar(&o.listenDNS, "listen-dns", "", "")
}

func cmdRun(ctx context.Context, opts Options, args []string, stderr io.Writer) int {
	var o runOptions
	ok := parse("run", args, func(fs *flag.FlagSet) { runFlags(fs, &o) })
	stateDir, spool, listen, listenHTTP, listenDNS := o.stateDir, o.spool, o.listen, o.listenHTTP, o.listenDNS
	if !ok || stateDir == "" || spool == "" || listen == "" {
		return usageError(stderr)
	}
	if listenDNS != "" {
		if !dnsAddress(listenDNS) {
			return fail(stderr, "the DNS address must be one IP address and a port, not all addresses")
		}
		if !canBindDNS(listenDNS) {
			return fail(stderr, "cannot listen on the address given for DNS")
		}
	}
	dir, err := statedir.Open(stateDir)
	if err != nil {
		return fail(stderr, "the state directory cannot be used")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fail(stderr, "cannot listen on the address given")
	}
	var httpLn net.Listener
	if listenHTTP != "" {
		httpLn, err = net.Listen("tcp", listenHTTP)
		if err != nil {
			_ = ln.Close()
			return fail(stderr, "cannot listen on the address given for port 80")
		}
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	// One budget for the receive windows of all the process's tunnels
	// ("Proposed for phase P", P-C15), made here, once a process.
	tun := tunnel.Config{Memory: tunnel.NewMemory(tunnel.ProcessWindowMemory)}
	err = red.RunServiceRelayTest(ctx, red.ServiceConfig{State: dir, Spool: spool, Listener: ln, HTTPListener: httpLn, DNSAddr: listenDNS, Tunnel: tun, Log: log}, opts.RelayTest)
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, red.ErrNotInitialised):
		return fail(stderr, "the state directory is not initialised; run init first")
	}
	return fail(stderr, "the service stopped")
}

// dnsAddress reports whether s names exactly one address to answer DNS on:
// an IP address literal, not the unspecified address, with a port that is not
// 0. The responder must listen on the public address alone, since a local
// resolver may hold port 53 elsewhere on the machine (SPEC §8).
func dnsAddress(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && !ap.Addr().IsUnspecified() && ap.Addr().Zone() == "" && ap.Port() != 0
}

// canBindDNS reports whether addr can be bound for UDP and TCP now. Red binds
// it only while it serves a pushed file; this finds an address that cannot be
// bound at start, as port 80's is found.
func canBindDNS(addr string) bool {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	defer pc.Close()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func cmdReceive(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	spool := DefaultSpool
	ok := parse("receive", args, func(fs *flag.FlagSet) {
		fs.StringVar(&spool, "spool", DefaultSpool, "")
	})
	if !ok || spool == "" {
		return usageError(stderr)
	}
	err := push.Receive(ctx, getenv(sshOriginalCommand), stdin, stdout, spool, push.Options{})
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, push.ErrCommand):
		return fail(stderr, "command refused")
	case errors.Is(err, push.ErrNoAnswer):
		return fail(stderr, "no answer from red in time")
	case errors.Is(err, push.ErrBusy):
		return fail(stderr, "red is busy with another request")
	}
	return fail(stderr, "the push failed")
}
