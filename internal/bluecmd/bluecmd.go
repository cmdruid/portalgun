// Package bluecmd is the portal-blue program (SPEC §9): `init`,
// `wildcard-authority`, `run`, `names`, the `link` and `key` commands,
// `register`, `map` and `unmap`. It is a package so that tests can run the
// program in-process.
//
// Nothing it prints repeats an argument, a file's content or what the
// authority said: errors are mapped to fixed lines. What `names` prints came
// from the service, and is printed with control characters removed. The one
// exception is the address of an authority's terms of service, which
// `wildcard-authority` prints for the operator to read, and only if it is
// plain printable text.
package bluecmd

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/link"
	"github.com/cmdruid/portalgun/internal/notify"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/state"
)

// The places (SPEC §9, Proposed, "Places") and the authorities.
const (
	DefaultState   = "/var/lib/portal-blue"
	DefaultSocket  = "/run/portal-blue/control.sock"
	ProductionCA   = "https://acme-v02.api.letsencrypt.org/directory"
	StagingCA      = "https://acme-staging-v02.api.letsencrypt.org/directory"
	profile        = "shortlived"
	maxRootsFile   = 1 << 20
	namesTimeout   = 10 * time.Second
	initTimeout    = 5 * time.Minute
	exitOK         = 0
	exitFailed     = 1
	exitUsage      = 2
	programName    = "portal-blue"
	usageLine      = "usage: portal-blue init <invite> --agree-tos [--state <dir>] [--authority <url> | --staging] [--authority-roots <file>] [--caa-identity <name>]\n       portal-blue wildcard-authority (--production | --authority <url>) --agree-tos [--state <dir>] [--authority-roots <file>] [--caa-identity <name>] [--profile <name>]\n       portal-blue run [--state <dir>] [--socket <path>] [--dial <host:port>] [--alarm <program>]\n       portal-blue names [--socket <path>]\n       portal-blue link new <name> [--ttl 24h] [--uses 1] [--session 12h] [--idle 2h] [--payload <text> | --payload-file <path>] [--socket <path>]\n       portal-blue link list <name> [--socket <path>]\n       portal-blue link revoke <name> <id> [--socket <path>]\n       portal-blue link revoke <name> --all [--socket <path>]\n       portal-blue key new <name> [--ttl <duration>] [--payload <text> | --payload-file <path>] [--socket <path>]\n       portal-blue key list <name> [--socket <path>]\n       portal-blue key revoke <name> <id> [--socket <path>]\n       portal-blue key revoke <name> --all [--socket <path>]\n       portal-blue register <name> --port <port> --mode <open|link> [--socket <path>]\n       portal-blue register --cancel <name> [--socket <path>]\n       portal-blue map <random-name> <port> [--socket <path>]\n       portal-blue unmap <random-name> [--socket <path>]"
	stdLogMessage  = "a library wrote to the standard log"
	tunnelPort     = "443"
	maxDialAddress = 300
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

// Options replace what `run` would otherwise take from the machine, so
// that a test can run the program in one process as several accounts. The
// zero value is the program as installed.
type Options struct {
	// Caller names each caller of the control socket. Nil means the
	// kernel (SO_PEERCRED).
	Caller control.CallerFunc
	// AccountFile returns the machine's account file. Nil means
	// /etc/passwd.
	AccountFile func() ([]byte, error)
	// PeerOf answers, for blue's connection from local to remote, what the
	// kernel says of the socket at its other end (blue's Config.PeerOf).
	// Nil means the kernel.
	PeerOf func(local, remote netip.AddrPort) (blue.Peer, error)
	// SocketDir, GroupFile and UnixPeerOf are blue's Config fields of the
	// same names, for a test that serves a socket destination: the
	// directory of sockets, the group file, and the kernel's answer about
	// a Unix connection. Zero values mean the machine's.
	SocketDir  string
	GroupFile  func() ([]byte, error)
	UnixPeerOf func(ino uint32, limit time.Duration) (blue.UnixSocket, error)
	// DialPort connects to 127.0.0.1 on a port, to judge who accepts on it
	// for register and map. Nil means a real TCP connection.
	DialPort func(ctx context.Context, port int) (net.Conn, error)
	// ConfirmAfter is blue's Config.ConfirmAfter: how long after serving a
	// link's confirmation page a confirmation counts. Zero means blue's
	// default, one second; a test sets it shorter so that it need not wait
	// for time.
	ConfirmAfter time.Duration
}

// MainOptions is MainContext with opts.
func MainOptions(ctx context.Context, opts Options, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	// Only `link new --payload-file -` reads standard input.
	if len(args) == 0 {
		return usage(stderr)
	}
	switch args[0] {
	case "init":
		return cmdInit(ctx, args[1:], stdout, stderr)
	case "wildcard-authority":
		return cmdWildcardAuthority(ctx, args[1:], stdout, stderr)
	case "run":
		return cmdRun(ctx, opts, args[1:], stderr)
	case "names":
		return cmdNames(ctx, args[1:], stdout, stderr)
	case "link":
		if len(args) < 2 {
			return usage(stderr)
		}
		switch args[1] {
		case "new":
			return cmdLinkNew(ctx, args[2:], stdin, stdout, stderr)
		case "list":
			return cmdLinkList(ctx, args[2:], stdout, stderr)
		case "revoke":
			return cmdLinkRevoke(ctx, args[2:], stdout, stderr)
		}
		return usage(stderr)
	case "key":
		return cmdKey(ctx, args[1:], stdin, stdout, stderr)
	case "register":
		return cmdRegister(ctx, args[1:], stdout, stderr)
	case "map":
		return cmdMap(ctx, args[1:], stdout, stderr)
	case "unmap":
		return cmdUnmap(ctx, args[1:], stdout, stderr)
	default:
		return usage(stderr)
	}
}

func usage(stderr io.Writer) int {
	fmt.Fprintln(stderr, usageLine)
	return exitUsage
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
	blue.ErrNotAgreed, blue.ErrConfigDiffers, blue.ErrNoConfig, blue.ErrConfig,
	blue.ErrInvite, blue.ErrAuthorityURL, blue.ErrProfile, blue.ErrRootsFile,
	blue.ErrDirectory, blue.ErrNoCAAIdentity, blue.ErrCAAIdentity, blue.ErrAccount,
	blue.ErrAccountAddress, blue.ErrNoKeys, state.ErrExposed,
	blue.ErrSameAuthority, blue.ErrWildcardDiffers, blue.ErrWildcardHalf,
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

func cmdInit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("init")
	agree := fl.Bool("agree-tos", false, "")
	stateDir := fl.String("state", DefaultState, "")
	authority := fl.String("authority", "", "")
	staging := fl.Bool("staging", false, "")
	rootsFile := fl.String("authority-roots", "", "")
	caa := fl.String("caa-identity", "", "")
	pos, err := parseWithOne(fl, args)
	if err != nil || len(pos) != 1 {
		return usage(stderr)
	}
	if *authority != "" && *staging {
		return usage(stderr)
	}
	if !*agree {
		return fail(stderr, message(blue.ErrNotAgreed, ""))
	}
	invite, err := pairing.ParseInvite(pos[0])
	if err != nil {
		return fail(stderr, "the invite is not valid")
	}
	dirURL := ProductionCA
	switch {
	case *staging:
		dirURL = StagingCA
	case *authority != "":
		dirURL = *authority
	}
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
	})
	if err != nil {
		return fail(stderr, message(err, "init failed"))
	}
	line, err := pair.Encode()
	if err != nil {
		return fail(stderr, "init failed")
	}
	fmt.Fprintln(stdout, line)
	return exitOK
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

// openState opens the state directory. Unless create is set, a directory
// that does not exist is not made.
func openState(path string, create bool) (*state.Dir, error) {
	abs, err := absPath(path)
	if err != nil {
		return nil, err
	}
	if !create {
		if _, err := os.Lstat(abs); errors.Is(err, fs.ErrNotExist) {
			return nil, blue.ErrNoConfig
		}
	}
	return state.Open(abs)
}

func cmdRun(ctx context.Context, opts Options, args []string, stderr io.Writer) int {
	fl := newFlags("run")
	stateDir := fl.String("state", DefaultState, "")
	socket := fl.String("socket", DefaultSocket, "")
	dial := fl.String("dial", "", "")
	alarmProgram := fl.String("alarm", "", "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return usage(stderr)
	}
	if *dial != "" && !validDial(*dial) {
		return usage(stderr)
	}
	// The alarm program is checked before anything is started (SPEC §9,
	// "The notify command and blue's alarm command"), and again by
	// notify.Run each time it is run.
	if *alarmProgram != "" && notify.Check(*alarmProgram) != nil {
		return fail(stderr, "the alarm program cannot be used: it must be an absolute path to an executable file that only root or this account can change")
	}

	logger := slog.New(slog.NewTextHandler(stderr, nil))
	// The certificate library writes a warning to the standard log, naming
	// blue's held loopback port, on every certificate order (SPEC §4, "The
	// first end-to-end run"). Whatever is written there becomes one fixed
	// line; the text is dropped.
	prevOut, prevFlags := log.Writer(), log.Flags()
	log.SetOutput(stdLogWriter{log: logger})
	log.SetFlags(0)
	defer func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	}()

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
			return fail(stderr, "the authority roots file named at init cannot be used")
		}
	}
	// The second account, if wildcard-authority opened one: its authority
	// and that authority's roots. No flag: the state directory says.
	var wildAuthority blue.Authority
	if wc, ok, err := blue.LoadWildcardConfig(dir); err != nil {
		return fail(stderr, message(err, "the second account's record cannot be read"))
	} else if ok {
		var wroots *x509.CertPool
		if wc.RootsFile != "" {
			if _, wroots, err = loadRoots(wc.RootsFile); err != nil {
				return fail(stderr, "the second authority's roots file named at wildcard-authority cannot be used")
			}
		}
		wildAuthority = blue.Authority{DirectoryURL: wc.DirectoryURL, Roots: wroots, Profile: wc.Profile}
	}
	addr := *dial
	if addr == "" {
		addr = net.JoinHostPort(cfg.TunnelName.String(), tunnelPort)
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
		TunnelAddr: addr,
		TunnelName: cfg.TunnelName,
		AdminKey:   cfg.AdminKey,
		Authority:  blue.Authority{DirectoryURL: cfg.DirectoryURL, Roots: roots, Profile: cfg.Profile},
		// The zero value when there is no second account.
		WildcardAuthority: wildAuthority,
		Log:               logger,
		Alarm:             alarm,
		AccountFile:       opts.AccountFile,
		PeerOf:            opts.PeerOf,
		SocketDir:         opts.SocketDir,
		GroupFile:         opts.GroupFile,
		UnixPeerOf:        opts.UnixPeerOf,
		DialPort:          opts.DialPort,
		// A test's, to confirm a link without waiting a real second.
		ConfirmAfter: opts.ConfirmAfter,
	})
	if err != nil {
		return fail(stderr, message(err, "the machine cannot start from this state directory"))
	}
	srv, err := control.Listen(control.Config{
		Path:    *socket,
		Handler: controlHandler(b),
		Caller:  opts.Caller,
		Log:     logger,
	})
	if err != nil {
		switch {
		case errors.Is(err, control.ErrInUse):
			return fail(stderr, "another service answers on the control socket")
		case errors.Is(err, control.ErrNotSocket):
			return fail(stderr, "the control socket's path holds something that is not a socket")
		case errors.Is(err, control.ErrExposedDir):
			return fail(stderr, "other accounts can write the control socket's directory")
		}
		return fail(stderr, "the control socket cannot be made")
	}
	defer srv.Close()
	logger.Info("service started")
	// Run keeps connecting to red until ctx ends, whether red can be
	// reached at the start or not, and whenever the tunnel ends; it returns
	// an error only if it cannot run at all.
	if err := b.Run(ctx); err != nil {
		return fail(stderr, "the machine could not run")
	}
	logger.Info("service stopped")
	return exitOK
}

// validDial accepts host:port with a port and no space or control
// character.
func validDial(s string) bool {
	if len(s) > maxDialAddress {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n > 0 && n < 65536
}

// stdLogWriter turns each write to the standard log into one fixed line.
type stdLogWriter struct{ log *slog.Logger }

func (w stdLogWriter) Write(p []byte) (int, error) {
	w.log.Warn(stdLogMessage)
	return len(p), nil
}

// ControlHandler is the handler `run` serves the control socket with, for
// b: a machine run some other way (a test's) answers the program's commands
// exactly as the service does.
func ControlHandler(b *blue.Blue) control.Handler { return controlHandler(b) }

// controlHandler answers the control socket's requests: names from the
// machine's overview, for any caller the socket admits; link-new, link-list,
// link-revoke and link-revoke-all by blue's one rule of who may manage a
// name's links, with the caller the kernel named; register and
// register-cancel by blue's rules of a request, and map and unmap by its
// rules of a mapping, with that caller too.
func controlHandler(b *blue.Blue) control.Handler {
	return func(c control.Caller, r control.Request) []byte {
		switch r.Kind {
		case control.RequestNames:
			return answer(namesAnswer(b.Overview(), c.UID).Marshal())
		case control.RequestLinkNew:
			return linkNewAnswer(b, c, r)
		case control.RequestLinkList:
			l, err := b.Links(c.UID, r.Name)
			if err != nil {
				return refusalFor(err)
			}
			return answer(linkListAnswer(l).Marshal())
		case control.RequestLinkRevoke:
			v, err := b.RevokeLink(c.UID, r.Name, link.ID(r.ID))
			if err != nil {
				return refusalFor(err)
			}
			return answer((&control.LinkRevoked{Revoked: true, Sessions: v.Sessions, Saved: v.Saved}).Marshal())
		case control.RequestLinkRevokeAll:
			v, err := b.RevokeLinks(c.UID, r.Name)
			if err != nil {
				return refusalFor(err)
			}
			return answer((&control.LinkRevoked{Revoked: true, Sessions: v.Sessions, Saved: v.Saved}).Marshal())
		case control.RequestKeyNew:
			m, err := b.NewKey(c.UID, r.Name, time.Duration(r.TTL)*time.Second, r.Payload)
			if err != nil {
				return keyRefusalFor(err)
			}
			exp := int64(0)
			if !m.Expires.IsZero() {
				exp = m.Expires.Unix()
			}
			return answer((&control.KeyMade{ID: m.ID, Key: m.Key, Expires: exp}).Marshal())
		case control.RequestKeyList:
			ks, err := b.Keys(c.UID, r.Name)
			if err != nil {
				return keyRefusalFor(err)
			}
			out := &control.KeyList{Keys: []control.KeyInfo{}}
			for _, k := range ks {
				out.Keys = append(out.Keys, control.KeyInfo{ID: k.ID, Made: k.Made, Expires: k.Expires, Payload: k.Payload})
			}
			return answer(out.Marshal())
		case control.RequestKeyRevoke:
			v, err := revokeOneKey(b, c.UID, r)
			if err != nil {
				return keyRefusalFor(err)
			}
			return answer(v.Marshal())
		case control.RequestKeyRevokeAll:
			v, err := revokeAllKeys(b, c.UID, r)
			if err != nil {
				return keyRefusalFor(err)
			}
			return answer(v.Marshal())
		case control.RequestRegister:
			return registerAnswer(b, c, r)
		case control.RequestRegisterCancel:
			return cancelAnswer(b, c, r)
		case control.RequestMap:
			return mapAnswer(b, c, r)
		case control.RequestUnmap:
			return unmapAnswer(b, c, r)
		}
		return nil
	}
}

// answer is an answer's bytes, or none if it could not be written.
func answer(b []byte, err error) []byte {
	if err != nil {
		return nil
	}
	return b
}

// linkOptions are a link-new request's options as blue takes them: whole
// seconds, and the payload.
func linkOptions(r control.Request) link.Options {
	return link.Options{
		TTL:     time.Duration(r.TTL) * time.Second,
		Uses:    int(r.Uses),
		Session: time.Duration(r.Session) * time.Second,
		Idle:    time.Duration(r.Idle) * time.Second,
		Payload: r.Payload,
	}
}

// linkNewAnswer makes a link and answers with it, or with the refusal that
// blue's error maps to.
func linkNewAnswer(b *blue.Blue, c control.Caller, r control.Request) []byte {
	m, err := b.NewLink(c.UID, r.Name, linkOptions(r))
	if err != nil {
		return refusalFor(err)
	}
	return answer((&control.LinkMade{ID: m.ID, Link: m.URL, Expires: m.Expires.Unix()}).Marshal())
}

// refusalFor is the refusal that an error of blue's link requests maps
// to; an error it does not know gets no answer.
func refusalFor(err error) []byte {
	switch {
	case errors.Is(err, blue.ErrLinkNotAllowed):
		return refusal(control.ReasonNotAllowed)
	case errors.Is(err, blue.ErrNotLinkName):
		return refusal(control.ReasonNotLinkName)
	case errors.Is(err, blue.ErrLinkNotSaved):
		return refusal(control.ReasonNotSaved)
	case errors.Is(err, blue.ErrLinkOptions):
		return refusal(control.ReasonOptionsNotAllowed)
	case errors.Is(err, blue.ErrLinksFull):
		return refusal(control.ReasonTooManyLinks)
	case errors.Is(err, blue.ErrNoSuchLink):
		return refusal(control.ReasonNoSuchLink)
	}
	return nil
}

// linkListAnswer is the link-list answer for l: times in seconds since
// 1970, lifetimes in seconds, and both arrays present even when empty.
func linkListAnswer(l link.Listing) *control.LinkList {
	out := &control.LinkList{Links: []control.LinkInfo{}, Sessions: []control.SessionInfo{}}
	for _, k := range l.Links {
		out.Links = append(out.Links, control.LinkInfo{
			ID: string(k.ID), Made: k.Made.Unix(), Expires: k.Expires.Unix(), UsesLeft: k.UsesLeft,
			Session: int64(k.Session / time.Second), Idle: int64(k.Idle / time.Second),
		})
	}
	for _, s := range l.Sessions {
		out.Sessions = append(out.Sessions, control.SessionInfo{
			ID: string(s.ID), Link: string(s.Link), Made: s.Made.Unix(), Expires: s.Expires.Unix(), Last: s.Last.Unix(),
		})
	}
	return out
}

// revokeOneKey and revokeAllKeys are the only places that call blue's key
// revocations and turn the result into the answer's count and Saved flag.
// With blue's present signatures, keys are in memory, so Saved is true.
func revokeOneKey(b *blue.Blue, uid uint32, r control.Request) (*control.KeysRevoked, error) {
	done, err := b.RevokeKey(uid, r.Name, r.ID)
	if err != nil {
		return nil, err
	}
	return &control.KeysRevoked{Revoked: done.Keys, Saved: done.Saved}, nil
}

func revokeAllKeys(b *blue.Blue, uid uint32, r control.Request) (*control.KeysRevoked, error) {
	done, err := b.RevokeKeys(uid, r.Name)
	if err != nil {
		return nil, err
	}
	return &control.KeysRevoked{Revoked: done.Keys, Saved: done.Saved}, nil
}

// keyRefusalFor is the refusal that an error of blue's key requests maps
// to, with the reasons the link requests use; an error it does not know
// gets no answer.
func keyRefusalFor(err error) []byte {
	switch {
	case errors.Is(err, blue.ErrKeyNotAllowed):
		return refusal(control.ReasonNotAllowed)
	case errors.Is(err, blue.ErrNotKeyName):
		return refusal(control.ReasonNotLinkName)
	case errors.Is(err, blue.ErrKeyNotMade), errors.Is(err, blue.ErrKeyNotSaved):
		return refusal(control.ReasonNotSaved)
	case errors.Is(err, blue.ErrKeyOptions):
		return refusal(control.ReasonOptionsNotAllowed)
	case errors.Is(err, blue.ErrKeysFull):
		return refusal(control.ReasonTooManyKeys)
	case errors.Is(err, blue.ErrNoSuchKey):
		return refusal(control.ReasonNoSuchKey)
	}
	return nil
}

// showsName says whether `names` tells the caller, an account number, of
// the name s: every name but a door is shown to everyone; a door only to
// root, to blue's own account (self) and to the name's account. It is a
// pure function.
func showsName(caller, self uint32, s blue.NameState) bool {
	if !s.Door {
		return true
	}
	return caller == 0 || caller == self || (s.HasOwner && s.OwnerUID == caller)
}

func refusal(reason string) []byte {
	out, err := (&control.Refusal{Refused: reason}).Marshal()
	if err != nil {
		return nil
	}
	return out
}

// namesAnswer is the names answer for the caller, an account number: the
// names showsName admits, and nothing in place of the others.
func namesAnswer(o blue.Overview, caller uint32) *control.Names {
	n := &control.Names{Tunnel: control.TunnelDown, Names: []control.Name{}}
	if o.TunnelUp {
		n.Tunnel = control.TunnelUp
	}
	if g := o.Grant; g != nil {
		n.Grant = &control.Grant{Serial: g.Serial, Signed: g.Signed, Expires: g.Expires}
	}
	for _, s := range o.Names {
		if !showsName(caller, o.Self, s) {
			continue
		}
		e := control.Name{Name: s.Name, Mode: string(s.Mode), Port: s.Port, Socket: s.Socket, Served: s.Served, Certificate: control.CertificateNone}
		if s.CertificateExpires > 0 {
			e.Certificate, e.Expires = control.CertificateValid, s.CertificateExpires
		}
		n.Names = append(n.Names, e)
	}
	return n
}

func cmdNames(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("names")
	socket := fl.String("socket", DefaultSocket, "")
	if err := fl.Parse(args); err != nil || fl.NArg() != 0 {
		return usage(stderr)
	}
	ctx, cancel := context.WithTimeout(ctx, namesTimeout)
	defer cancel()
	out, err := control.Call(ctx, *socket, control.NamesRequest())
	if err != nil {
		if errors.Is(err, control.ErrNoService) {
			return fail(stderr, "the service is not running, or its control socket cannot be reached")
		}
		return fail(stderr, "the service did not answer")
	}
	n, err := control.ParseNames(out)
	if err != nil {
		if r, rerr := control.ParseRefusal(out); rerr == nil {
			return fail(stderr, "the service refused: "+clean(r.Refused))
		}
		return fail(stderr, "the service's answer is not in the accepted form")
	}
	printNames(stdout, n)
	return exitOK
}

func printNames(w io.Writer, n *control.Names) {
	fmt.Fprintf(w, "tunnel  %s\n", clean(n.Tunnel))
	if g := n.Grant; g != nil {
		fmt.Fprintf(w, "grant   serial %d, signed %s, expires %s\n", g.Serial, when(g.Signed), when(g.Expires))
	} else {
		fmt.Fprintln(w, "grant   none")
	}
	if len(n.Names) == 0 {
		fmt.Fprintln(w, "no names")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tMODE\tDESTINATION\tSERVED\tCERTIFICATE")
	for _, e := range n.Names {
		port := "-"
		if e.Port > 0 {
			port = strconv.Itoa(e.Port)
		}
		if e.Socket != "" {
			port = "socket " + clean(e.Socket)
		}
		served := "no"
		if e.Served {
			served = "yes"
		}
		cert := clean(e.Certificate)
		if e.Certificate == control.CertificateValid {
			cert += " until " + when(e.Expires)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", clean(e.Name), clean(e.Mode), port, served, cert)
	}
	_ = tw.Flush()
}

func when(sec int64) string {
	return time.Unix(sec, 0).UTC().Format(time.RFC3339)
}

// clean removes control characters, so that nothing the service sent can
// move the cursor or change the terminal.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\t' {
			return -1
		}
		return r
	}, s)
}
