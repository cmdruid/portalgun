// Package bluecmd is the portal-blue program (SPEC §9): `setup`,
// `wildcard-issuer` and `run`. It is a package so that tests can run the
// program in-process. Keys and links are made by the admin and listed in the
// grant (SPEC §6, "Proposed for phase N"); this program makes none, and
// listens for no local command: what a machine serves is read with
// `portalgun status`.
//
// Nothing it prints repeats an argument, a file's content or what the
// authority said: errors are mapped to fixed lines. The one exception is the
// address of an authority's terms of service, which `wildcard-issuer` prints
// for the operator to read, and only if it is plain printable text.
package bluecmd

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/notify"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/state"
)

// The places (SPEC §9, Proposed, "Places") and the authorities.
const (
	DefaultState = "/var/lib/portal-blue"
	ProductionCA = "https://acme-v02.api.letsencrypt.org/directory"
	StagingCA    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	profile      = "shortlived"
	maxRootsFile = 1 << 20
	initTimeout  = 5 * time.Minute
	exitOK       = 0
	exitFailed   = 1
	exitUsage    = 2
	// exitUnconfined is the exit status of a start refused because the
	// unit does not confine the network (D-14). The unit lists it in
	// RestartPreventExitStatus=: systemd does not start it again.
	exitUnconfined = 3
	programName    = "portal-blue"
	maxDialAddress = 64
	// relayPort is the gateway's port of its CONNECT relay ("Proposed for
	// phase P", D-12), at the address of --dial.
	relayPort = 80
	// alarmUnconfined is the alarm line of a start refused because the unit
	// does not confine the network (D-14).
	alarmUnconfined = "portal-blue alarm: unconfined"
)

// Main runs the program with args (without the program's name) and returns
// its exit status. SIGINT and SIGTERM end `run` cleanly.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return MainContext(ctx, args, stdin, stdout, stderr)
}

// MainContext is Main with a context: when it ends, `run` stops.
func MainContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return MainOptions(ctx, Options{}, args, stdin, stdout, stderr)
}

// Options replace what `run` would otherwise take from the machine. The
// zero value is the program as installed.
type Options struct {
	// ConfirmAfter is blue's Config.ConfirmAfter: how long after serving a
	// link's confirmation page a confirmation counts. Zero means blue's
	// default, one second; a test sets it shorter so that it need not wait
	// for time.
	ConfirmAfter time.Duration
	// SendProbe is blue's Config.SendProbe: nil means the system's, which
	// sends the start-up self-test's datagrams ("Proposed for phase P",
	// D-14). A test gives its own, so that it sends no packet.
	SendProbe func(netip.AddrPort) error
	// RelayPort replaces the relay's port 80 at the address of --dial
	// (D-12). Zero means 80; a test whose gateway cannot have port 80 sets
	// it.
	RelayPort uint16
	// RelayTestPorts is blue's Config.RelayTestPorts: for test worlds only,
	// a test authority's own ports, carried by the relay as 443 would be. No
	// flag, file or environment variable reaches it.
	RelayTestPorts []uint16
	// Dial is blue's Config.DialContext, the tunnel's dialer: nil means a
	// plain TCP connection. A test world gives one that fails the test on
	// any address but the gateway's.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// MainOptions is MainContext with opts.
func MainOptions(ctx context.Context, opts Options, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// No command reads standard input.
	if len(args) == 0 {
		return usage(stderr)
	}
	switch args[0] {
	case "help":
		return cmdHelp(args[1:], stdout, stderr)
	case "setup":
		return cmdSetup(ctx, args[1:], stdout, stderr)
	case "wildcard-issuer":
		return cmdWildcardIssuer(ctx, args[1:], stdout, stderr)
	case "run":
		return cmdRun(ctx, opts, args[1:], stderr)
	case "check-state":
		return cmdCheckState(args[1:], stderr)
	default:
		return usage(stderr)
	}
}

// fail prints one fixed line and returns exitFailed.
func fail(stderr io.Writer, line string) int {
	fmt.Fprintln(stderr, programName+": "+line)
	return exitFailed
}

// newFlags is a flag set that prints nothing: the flag package's own
// messages repeat the arguments.
func newFlags(name string) *flag.FlagSet {
	fl := flag.NewFlagSet(name, flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	fl.Usage = func() {}
	return fl
}

// parseWithOne parses args with one positional argument allowed before or
// after the flags; it returns the positional ones.
func parseWithOne(fl *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos = append(pos, args[0])
		args = args[1:]
	}
	if err := fl.Parse(args); err != nil {
		return nil, err
	}
	return append(pos, fl.Args()...), nil
}

// The errors whose own text is fixed and may be printed. Anything else is
// printed as the command's fixed line.
var printable = []error{
	blue.ErrOtherVersion,
	blue.ErrNotAgreed, blue.ErrConfigDiffers, blue.ErrNoConfig, blue.ErrConfig,
	blue.ErrInvite, blue.ErrAuthorityURL, blue.ErrProfile, blue.ErrRootsFile,
	blue.ErrDirectory, blue.ErrNoCAAIdentity, blue.ErrCAAIdentity, blue.ErrAccount,
	blue.ErrAccountAddress, blue.ErrNoKeys, state.ErrExposed,
	blue.ErrSameAuthority, blue.ErrWildcardDiffers, blue.ErrWildcardHalf,
	blue.ErrUnconfined, blue.ErrChallengeListener,
}

// message is a fixed line for err: the text of the first printable error it
// wraps, without the package's prefix, or other.
func message(err error, other string) string {
	for _, p := range printable {
		if errors.Is(err, p) {
			text := p.Error()
			if i := strings.Index(text, ": "); i >= 0 {
				text = text[i+2:]
			}
			return text
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "stopped before it finished"
	}
	return other
}

func cmdSetup(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("setup")
	agree := fl.Bool("agree-tos", false, "")
	stateDir := fl.String("state", DefaultState, "")
	authority := fl.String("authority", "", "")
	production := fl.Bool("production", false, "")
	rootsFile := fl.String("authority-roots", "", "")
	caa := fl.String("caa-identity", "", "")
	// The machine's two loosenings ("Proposed for phase P", D-1): without
	// them it takes sockets only, and its unit must confine the network.
	allowPorts := fl.Bool("allow-ports", false, "")
	allowUnconfined := fl.Bool("allow-unconfined", false, "")
	pos, err := parseWithOne(fl, args)
	if err != nil || len(pos) != 1 {
		return usageOf(stderr, "setup")
	}
	if *authority != "" && *production {
		return usageOf(stderr, "setup")
	}
	if !*agree {
		return fail(stderr, message(blue.ErrNotAgreed, ""))
	}
	invite, err := pairing.ParseInvite(pos[0])
	if err != nil {
		return fail(stderr, "the invite is not valid")
	}
	dirURL := setupAuthority(*production, *authority)
	var roots *x509.CertPool
	rootsPath := ""
	if *rootsFile != "" {
		if rootsPath, roots, err = loadRoots(*rootsFile); err != nil {
			return fail(stderr, "the authority roots file cannot be used: it must be a readable PEM file of certificates")
		}
	}
	dir, err := openState(*stateDir, true)
	if err != nil {
		return fail(stderr, message(err, "the state directory cannot be used"))
	}
	ctx, cancel := context.WithTimeout(ctx, initTimeout)
	defer cancel()
	pair, err := blue.Setup(ctx, dir, invite, blue.SetupOptions{
		Authority:          blue.Authority{DirectoryURL: dirURL, Roots: roots, Profile: profile},
		AuthorityRootsFile: rootsPath,
		AgreeTOS:           true,
		CAAIdentity:        *caa,
		AllowPorts:         *allowPorts,
		AllowUnconfined:    *allowUnconfined,
	})
	if err != nil {
		return fail(stderr, message(err, "setup failed"))
	}
	line, err := pair.Encode()
	if err != nil {
		return fail(stderr, "setup failed")
	}
	fmt.Fprintln(stdout, line)
	return exitOK
}

// setupAuthority is the directory address setup uses (SPEC §9): the staging
// authority's unless --production or --authority says otherwise.
func setupAuthority(production bool, authority string) string {
	switch {
	case production:
		return ProductionCA
	case authority != "":
		return authority
	}
	return StagingCA
}

// loadRoots reads a PEM file of certificates, at most maxRootsFile bytes,
// and returns its absolute path and the pool.
func loadRoots(path string) (string, *x509.CertPool, error) {
	abs, err := absPath(path)
	if err != nil {
		return "", nil, err
	}
	f, err := os.Open(abs)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRootsFile+1))
	if err != nil {
		return "", nil, err
	}
	if len(b) > maxRootsFile {
		return "", nil, errors.New("too large")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return "", nil, errors.New("no certificate")
	}
	return abs, pool, nil
}

func absPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	return filepath.Abs(p)
}

// openState opens the state directory. Before anything is made, opened or
// removed in it, its configuration alone is read (blue.CheckVersion): a
// directory of another version of portalgun is refused, unchanged, with
// blue.ErrOtherVersion (SPEC §6, "Proposed for phase O", "Versions"). Only
// setup (create) may open a directory that has not been set up, which it
// makes if it does not exist; any other command refuses one, unchanged,
// with blue.ErrNoConfig.
func openState(path string, create bool) (*state.Dir, error) {
	abs, err := absPath(path)
	if err != nil {
		return nil, err
	}
	if err := blue.CheckVersion(abs, !create); err != nil {
		return nil, err
	}
	return state.Open(abs)
}

func cmdRun(ctx context.Context, opts Options, args []string, stderr io.Writer) int {
	fl := newFlags("run")
	stateDir := fl.String("state", DefaultState, "")
	dial := fl.String("dial", "", "")
	alarmProgram := fl.String("alarm", "", "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return usageOf(stderr, "run")
	}
	// The gateway by address, never by name ("Proposed for phase P", D-10,
	// D-11): run resolves nothing.
	gateway, ok := parseDial(*dial)
	if !ok {
		return usageOf(stderr, "run")
	}
	// The alarm program is checked before anything is started (SPEC §9,
	// "The notify command and blue's alarm command"), and again by
	// notify.Run each time it is run.
	if *alarmProgram != "" && notify.Check(*alarmProgram) != nil {
		return fail(stderr, "the alarm program cannot be used: it must be an absolute path to an executable file that only root or this account can change")
	}

	logger := slog.New(slog.NewTextHandler(stderr, nil))

	dir, err := openState(*stateDir, false)
	if err != nil {
		return fail(stderr, message(err, "the state directory cannot be used"))
	}
	cfg, err := blue.LoadConfig(dir)
	if err != nil {
		return fail(stderr, message(err, "the configuration cannot be read"))
	}
	var roots *x509.CertPool
	if cfg.RootsFile != "" {
		if _, roots, err = loadRoots(cfg.RootsFile); err != nil {
			return fail(stderr, "the authority roots file named at setup cannot be used")
		}
	}
	// The second account, if wildcard-issuer opened one: its authority
	// and that authority's roots. No flag: the state directory says.
	var wildAuthority blue.Authority
	if wc, ok, err := blue.LoadWildcardConfig(dir); err != nil {
		return fail(stderr, message(err, "the second account's record cannot be read"))
	} else if ok {
		var wroots *x509.CertPool
		if wc.RootsFile != "" {
			if _, wroots, err = loadRoots(wc.RootsFile); err != nil {
				return fail(stderr, "the second authority's roots file named at wildcard-issuer cannot be used")
			}
		}
		wildAuthority = blue.Authority{DirectoryURL: wc.DirectoryURL, Roots: wroots, Profile: wc.Profile}
	}
	rport := opts.RelayPort
	if rport == 0 {
		rport = relayPort
	}
	var alarm func(context.Context, string)
	if prog := *alarmProgram; prog != "" {
		alarm = func(ctx context.Context, line string) {
			if err := notify.Run(ctx, prog, []string{line}, 0); err != nil && ctx.Err() == nil {
				logger.Warn("the alarm program did not run to a good end")
			}
		}
	}
	b, err := blue.New(blue.Config{
		State:      dir,
		TunnelAddr: gateway.String(),
		// The relay is the gateway's own address (D-12).
		Relay:      netip.AddrPortFrom(gateway.Addr(), rport),
		TunnelName: cfg.TunnelName,
		AdminKey:   cfg.AdminKey,
		Authority:  blue.Authority{DirectoryURL: cfg.DirectoryURL, Roots: roots, Profile: cfg.Profile},
		// The zero value when there is no second account.
		WildcardAuthority: wildAuthority,
		Log:               logger,
		Alarm:             alarm,
		// Blue's own account, from the process alone: nothing else sets it.
		OwnUID: uint32(os.Geteuid()),
		// A test's, to confirm a link without waiting a real second.
		ConfirmAfter: opts.ConfirmAfter,
		// The machine's choices at setup, from its configuration alone
		// ("Proposed for phase P", D-1): no flag of run changes them.
		AllowPorts:      cfg.AllowPorts,
		AllowUnconfined: !cfg.HostConfines,
		SendProbe:       opts.SendProbe,
		RelayTestPorts:  opts.RelayTestPorts,
		DialContext:     opts.Dial,
	})
	if err != nil {
		return fail(stderr, message(err, "the machine cannot start from this state directory"))
	}
	// Run keeps connecting to red until ctx ends, whether red can be
	// reached at the start or not, and whenever the tunnel ends; it returns
	// an error only if it cannot run at all.
	if err := b.Run(ctx); err != nil {
		if errors.Is(err, blue.ErrUnconfined) {
			if alarm != nil {
				// Nothing was started, so blue's own alarm queue never was:
				// the one line goes to the program from here. The unit does
				// not start it again (exitUnconfined), so it is raised once.
				alarm(ctx, alarmUnconfined)
			}
			fail(stderr, message(err, "the machine could not run"))
			return exitUnconfined
		}
		return fail(stderr, message(err, "the machine could not run"))
	}
	logger.Info("service stopped")
	return exitOK
}

// parseDial reads --dial ("Proposed for phase P", D-11): the gateway's
// address as one IP literal of one family and a port, "192.0.2.10:443" or
// "[2001:db8::10]:443": no name, no zone, no IPv4-mapped IPv6 address, not
// the unspecified address, and a port other than 0.
func parseDial(s string) (netip.AddrPort, bool) {
	if s == "" || len(s) > maxDialAddress {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, false
	}
	a := ap.Addr()
	if a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || ap.Port() == 0 {
		return netip.AddrPort{}, false
	}
	return ap, true
}
