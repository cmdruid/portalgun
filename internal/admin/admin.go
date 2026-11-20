// Package admin is the program portalgun (SPEC §9): the registry's commands,
// the signing of what red is sent, and the push.
//
// It runs as root on the admin host. Red is not trusted: whatever comes back
// from a push is hostile input, and so is every DNS answer. Arguments are
// typed by the operator, but no message repeats one (SPEC §5: "A refusal
// never repeats the name it refuses"): every error line is a fixed text, and
// the standard flag package's own messages, which repeat the input, are
// discarded. A name is printed only after the registry has accepted it.
package admin

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/cmdruid/portalgun/internal/clock"
	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/registry"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
)

// The defaults of the global flags.
const (
	DefaultDir      = "/var/lib/portalgun"
	DefaultSSH      = "ssh"
	DefaultResolver = "https://dns.quad9.net/dns-query"
	DefaultTPM      = "/dev/tpmrm0"
)

// The exit statuses.
const (
	exitOK      = 0
	exitFail    = 1
	exitUsage   = 2
	exitPending = 3
)

// lockFile is the file in the admin directory that a run holds locked.
const lockFile = "lock"

// The fixed texts of taking the lock.
const (
	msgLockFile = "the admin directory's lock file cannot be opened"
	msgLockHeld = "another run of portalgun holds the admin directory; try again when it is done"
)

// Env is everything a run depends on, so that a test can supply it.
type Env struct {
	// Dir is the admin directory.
	Dir       string
	Clock     clock.Clock
	Resolver  Resolver
	Transport Transport
	// SSH is the program `gateway add` runs for the operator's own sessions
	// with a public host; empty is DefaultSSH.
	SSH string
	// Wait waits for d, or until ctx ends; nil is a real timer. `gateway add`
	// waits with it between looks at the zone's records.
	Wait  func(ctx context.Context, d time.Duration) error
	Stdin io.Reader
	// Terminal is standard input when it is a terminal, through which `key
	// add` prompts with echo turned off; nil when standard input is not a
	// terminal, and `key add` then reads it as it comes. Main sets it from
	// standard input (terminalOf).
	Terminal Terminal
	Stdout   io.Writer
	Stderr   io.Writer
	// Signer is the kind of grant key to make at first use, "file" or
	// "tpm", or "" when the operator did not say, which means "file". Once
	// the registry records a kind, that kind is used, and a Signer that
	// names another is refused (SPEC §12).
	Signer string
	// TPM is the TPM's device, or a software TPM's socket; "" means
	// DefaultTPM.
	TPM string
	// Rand is where random bytes come from, for the labels of unlisted portals;
	// nil means the system's source.
	Rand io.Reader
	// KnownAuthority is for test worlds only: the table of known
	// authorities a grant's authorities are taken from ("Proposed for phase
	// P", D-12.4). Nil, as in every program, is registry.KnownAuthorityHost;
	// a test world adds its test authority's host. No flag, file or
	// environment variable of the program sets it.
	KnownAuthority func(host string) bool
}

// Options are for test worlds only: the zero value is the program as
// installed.
type Options struct {
	// KnownAuthority is Env.KnownAuthority.
	KnownAuthority func(host string) bool
}

// knownAuthority is the run's table of known authorities.
func (r *runner) knownAuthority() func(string) bool {
	if r.env.KnownAuthority != nil {
		return r.env.KnownAuthority
	}
	return registry.KnownAuthorityHost
}

// Main builds the real dependencies from the global flags and runs the
// command in args (the arguments after the program's name). It returns the
// exit status.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return MainOptions(Options{}, args, stdin, stdout, stderr)
}

// MainOptions is Main with opts, for the test-only programs under test/.
func MainOptions(opts Options, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlagSet("portalgun")
	dir := fs.String("dir", DefaultDir, "")
	ssh := fs.String("ssh", DefaultSSH, "")
	resolver := fs.String("resolver", DefaultResolver, "")
	roots := fs.String("resolver-roots", "", "")
	signer := fs.String("signer", "", "")
	tpm := fs.String("tpm", DefaultTPM, "")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		io.WriteString(stderr, groupedUsage())
		return exitUsage
	}
	if !validSignerFlag(*signer) {
		fmt.Fprintln(stderr, "portalgun: --signer is file or tpm")
		return exitUsage
	}
	var pool *x509.CertPool
	if *roots != "" {
		pem, err := os.ReadFile(*roots)
		pool = x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			fmt.Fprintln(stderr, "portalgun: the resolver roots file cannot be used")
			return exitUsage
		}
	}
	doh, err := NewDoH(*resolver, pool)
	if err != nil {
		fmt.Fprintln(stderr, "portalgun: the resolver must be an https address")
		return exitUsage
	}
	// An interrupt, a termination or a hang-up (the terminal closed) ends
	// the context, so that a prompt waiting puts the terminal back.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return Run(ctx, Env{
		Dir: *dir, Clock: clock.System(), Resolver: doh,
		Transport: ExecTransport{SSH: *ssh, Dir: *dir}, SSH: *ssh,
		Stdin: stdin, Terminal: terminalOf(stdin), Stdout: stdout, Stderr: stderr,
		Signer: *signer, TPM: *tpm, KnownAuthority: opts.KnownAuthority,
	}, fs.Args())
}

// newFlagSet returns a flag set that prints nothing: its own messages repeat
// the input.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parseMixed parses args so that flags may stand before or after the
// positional arguments, and returns the positional ones.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, bool) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, false
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, true
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// action is a parsed command, ready to run with the registry open.
type action func(r *runner) int

// parsed is the result of reading a command line: an action, or the fixed
// text of why it is a usage error (empty for the general usage).
type parsed struct {
	act action
	msg string
	// local is true for an action that runs without the admin directory:
	// it reads and changes nothing there.
	local bool
	// out is text for standard output with status 0 (`help`).
	out string
	// cmd names the command whose forms a usage error shows (L-1); empty
	// shows the grouped usage.
	cmd []string
}

func usageErr(msg string) parsed { return parsed{msg: msg} }

// runner is one run of one command.
type runner struct {
	env Env
	ctx context.Context
	dir *state.Dir
	reg *registry.Registry
	// The admin's signer once loadSigner has made or loaded it, and the TPM
	// it signs through, if any, which is closed when the run ends.
	signer signed.Signer
	tpm    *signed.TPM
	// unvouched is set when the resolver gave an answer it did not vouch
	// for (ErrNotValidated); unvouchedSaid when the run has said so itself.
	// Otherwise the run ends by saying so (see vouchWatch).
	unvouched, unvouchedSaid bool
	// toStderr sends what say prints to standard error: `key add`, `key
	// generate` and `link generate` keep standard output for their one line.
	toStderr bool
}

// vouchWatch passes lookups to a Resolver and remembers whether any answer
// came back unvouched, so that every command that looks names up (gateway add
// among them) can name the cause, whatever line of its own it printed.
type vouchWatch struct {
	inner Resolver
	seen  *bool
}

func (v vouchWatch) note(err error) {
	if errors.Is(err, ErrNotValidated) {
		*v.seen = true
	}
}

func (v vouchWatch) Addresses(ctx context.Context, n names.Name) ([]netip.Addr, error) {
	out, err := v.inner.Addresses(ctx, n)
	v.note(err)
	return out, err
}

func (v vouchWatch) CAA(ctx context.Context, n names.Name) ([]CAARecord, error) {
	out, err := v.inner.CAA(ctx, n)
	v.note(err)
	return out, err
}

func (v vouchWatch) NameServers(ctx context.Context, z names.Name) ([]names.Name, error) {
	out, err := v.inner.NameServers(ctx, z)
	v.note(err)
	return out, err
}

// ChallengeNameServers passes the lookup on if the Resolver can make it.
func (v vouchWatch) ChallengeNameServers(ctx context.Context, n names.Name) ([]names.Name, error) {
	c, ok := v.inner.(ChallengeResolver)
	if !ok {
		return nil, ErrLookup
	}
	out, err := c.ChallengeNameServers(ctx, n)
	v.note(err)
	return out, err
}

func (v vouchWatch) DS(ctx context.Context, z names.Name) ([]string, error) {
	out, err := v.inner.DS(ctx, z)
	v.note(err)
	return out, err
}

// finish ends a run: if the resolver did not vouch for an answer and the
// run has not said so, it says so.
func (r *runner) finish(code int) int {
	if r.unvouched && !r.unvouchedSaid {
		fmt.Fprintln(r.env.Stderr, "portalgun: "+msgUnvouched)
	}
	return code
}

func (r *runner) say(format string, a ...any) {
	w := r.env.Stdout
	if r.toStderr {
		w = r.env.Stderr
	}
	fmt.Fprintf(w, format+"\n", a...)
}

func (r *runner) fail(text string) int {
	fmt.Fprintln(r.env.Stderr, "portalgun: "+text)
	return exitFail
}

func (r *runner) now() int64 { return r.env.Clock.Now().Unix() }

func rfc3339(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// logAction records an action; text is built from validated names only.
func (r *runner) logAction(text string) {
	if err := r.reg.LogAction(r.now(), text); err != nil {
		fmt.Fprintln(r.env.Stderr, "portalgun: the action could not be recorded in the log")
	}
}

// Run runs one command, given as the arguments after the global flags, and
// returns the exit status: 0 done, 1 refused or failed, 2 usage, 3 the change
// was made and kept but the push did not go through.
func Run(ctx context.Context, env Env, args []string) int {
	return run(ctx, env, parseCommand(args))
}

// run runs one parsed command, as Run does.
func run(ctx context.Context, env Env, p parsed) int {
	if p.act == nil {
		if p.out != "" {
			io.WriteString(env.Stdout, p.out)
			return exitOK
		}
		if p.msg == "" {
			if f := formsOf(p.cmd); f != "" {
				io.WriteString(env.Stderr, f)
			} else {
				io.WriteString(env.Stderr, groupedUsage())
			}
		} else {
			fmt.Fprintln(env.Stderr, "portalgun: "+p.msg)
		}
		return exitUsage
	}
	r := &runner{env: env, ctx: ctx}
	if env.Resolver != nil {
		r.env.Resolver = vouchWatch{inner: env.Resolver, seen: &r.unvouched}
	}
	defer r.closeTPM()
	if p.local {
		return r.finish(p.act(r))
	}
	// The registry's version is read, read-only, before anything in the
	// directory is created, changed or removed: a registry of another
	// version is refused with the directory exactly as it was (SPEC §6,
	// "Proposed for phase O", Versions). A lock file that is there already
	// is taken first, so that the version is not read while another run
	// writes; flock changes nothing in the file. A registry whose version
	// cannot be read, with a journal that is not empty beside it (a crash in
	// the middle of a commit), is let through: the open below rolls the
	// journal back and judges the version.
	lock, err := os.OpenFile(filepath.Join(env.Dir, lockFile), os.O_RDWR, 0)
	switch {
	case err == nil:
		defer lock.Close()
		if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			return r.fail(msgLockHeld)
		}
	case !errors.Is(err, os.ErrNotExist):
		return r.fail(msgLockFile)
	}
	if err := registry.CheckVersion(env.Dir); errors.Is(err, registry.ErrSchema) {
		return r.fail(msgOtherVersion)
	} else if err != nil {
		return r.fail("the registry cannot be opened")
	}
	dir, err := state.Open(env.Dir)
	if err != nil {
		return r.fail("the admin directory cannot be opened, or others can read it")
	}
	r.dir = dir
	if lock == nil {
		lock, err = os.OpenFile(filepath.Join(dir.Path(), lockFile), os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return r.fail(msgLockFile)
		}
		defer lock.Close()
		if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			return r.fail(msgLockHeld)
		}
	}
	reg, err := registry.Open(dir)
	if errors.Is(err, registry.ErrSchema) {
		return r.fail(msgOtherVersion)
	}
	if err != nil {
		return r.fail("the registry cannot be opened")
	}
	defer reg.Close()
	r.reg = reg
	return r.finish(p.act(r))
}

// parseCommand reads the command word and the arguments after it. A usage
// error of a known command carries its words, so that its full forms are shown.
func parseCommand(args []string) parsed {
	if len(args) == 0 {
		return usageErr("")
	}
	cmd := args[:1]
	rest := args[1:]
	var p parsed
	switch args[0] {
	case "help":
		return parseHelp(rest)
	case "push":
		p = parsePush(rest)
	case "status":
		p = parseStatus(rest)
	case "check":
		p = parseCheck(rest)
	case "verify":
		p = parseOne(rest, cmdVerify)
	case "close":
		p = parseOne(rest, cmdClose)
	case "release":
		p = parseRelease(rest)
	case "list":
		p = parseList(rest)
	case "open":
		p = parseOpen(rest)
	case "set":
		p = parseSet(rest)
	case "revoke":
		p = parseRevoke(rest)
	case "gateway", "machine", "key", "link":
		if len(rest) == 0 {
			return parsed{cmd: cmd}
		}
		cmd = args[:2]
		sub, rest := args[0]+" "+rest[0], rest[1:]
		switch sub {
		case "gateway add":
			p = parseGatewayAdd(rest)
		case "gateway upgrade":
			p = parseGatewayUpgrade(rest)
		case "gateway show":
			p = parseGatewayShow(rest)
		case "gateway list":
			p = parseNoArgs(rest, cmdGatewayList)
		case "gateway rm":
			p = parseOne(rest, cmdGatewayRm)
		case "machine add":
			p = parseMachineAdd(rest)
		case "machine rm":
			p = parseOne(rest, cmdMachineRm)
		case "machine list":
			p = parseNoArgs(rest, cmdMachineList)
		case "machine issuer-account":
			p = parseIssuerAccount(rest)
		case "machine wildcard":
			p = parseMachineWildcard(rest)
		case "key add":
			p = parseKeyAdd(rest)
		case "key generate":
			p = parseKeyGenerate(rest)
		case "key list":
			p = parseCredList(rest, keyKind)
		case "key revoke":
			p = parseCredRevoke(rest, keyKind)
		case "link generate":
			p = parseLinkGenerate(rest)
		case "link list":
			p = parseCredList(rest, linkKind)
		case "link revoke":
			p = parseCredRevoke(rest, linkKind)
		default:
			return parsed{cmd: args[:1]}
		}
	default:
		return usageErr("")
	}
	if p.act == nil && p.msg == "" {
		p.cmd = cmd
	}
	return p
}

// parseHelp reads `help [<command>]`: the grouped usage, or the full forms of
// the command named, on standard output with status 0 (L-16). Words that name
// no command are a usage error.
func parseHelp(rest []string) parsed {
	if len(rest) == 0 {
		return parsed{out: groupedUsage()}
	}
	if len(rest) > 2 {
		return usageErr("")
	}
	if f := formsOf(rest); f != "" {
		return parsed{out: f}
	}
	return usageErr("")
}
