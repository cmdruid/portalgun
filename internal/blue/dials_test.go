package blue

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/printer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The module's path: the packages of it that portal-blue links in are the
// ones read.
const modulePath = "github.com/cmdruid/portalgun"

// netAllowed are the objects of package net that open, bind, send or look
// up nothing: addresses, errors, connections already open, and pure text
// functions. Every other object of net used by code portal-blue links in is
// listed (default deny), so a new way to reach the network, a name lookup
// or an indirect dial among them, fails the test.
var netAllowed = map[string]bool{
	"net.Addr": true, "net.Conn": true, "net.Listener": true, "net.Error": true,
	"net.ErrClosed": true, "net.OpError": true, "net.DNSError": true, "net.AddrError": true,
	"net.ParseError": true, "net.InvalidAddrError": true, "net.UnknownNetworkError": true,
	"net.IP": true, "net.IPv4": true, "net.IPNet": true, "net.IPMask": true, "net.ParseIP": true,
	"net.ParseCIDR": true, "net.TCPAddr": true, "net.UDPAddr": true, "net.UnixAddr": true,
	"net.TCPAddrFromAddrPort": true, "net.UDPAddrFromAddrPort": true,
	"net.JoinHostPort": true, "net.SplitHostPort": true, "net.Pipe": true,
	"net.Buffers": true, "net.TCPConn": true, "net.UnixConn": true, "net.UnixListener": true,
	"net.ErrWriteToConnected": true,
}

// netAllowedMethod reports whether a method of package net is allowed: the
// methods of a connection, a listener or an address, which act on what is
// already open; never a Dialer's, a Resolver's or a ListenConfig's, nor a
// datagram connection's sends.
func netAllowedMethod(full string) bool {
	for _, deny := range []string{"(*net.Dialer).", "(*net.Resolver).", "(*net.ListenConfig).", ").WriteTo", ").WriteMsg"} {
		if strings.Contains(full, deny) {
			return false
		}
	}
	return true
}

// otherDenied are the objects of other packages that reach the network:
// HTTP's own clients and its package-level client and transport (a client
// with no transport uses DefaultTransport), TLS's dials, the system calls
// that make, bind, connect or send on a socket, and certmagic's issuer,
// which reaches the authority itself.
var otherDenied = map[string]bool{
	"net/http.Get": true, "net/http.Post": true, "net/http.PostForm": true, "net/http.Head": true,
	"net/http.DefaultClient": true, "net/http.DefaultTransport": true, "net/http.ProxyFromEnvironment": true,
	"net/http.Client": true, "(*net/http.Client).Do": true, "(*net/http.Client).Get": true,
	"(*net/http.Client).Post": true, "(*net/http.Client).PostForm": true, "(*net/http.Client).Head": true,
	"(*net/http.Transport).RoundTrip": true, "crypto/tls.Dial": true, "crypto/tls.DialWithDialer": true,
	"crypto/tls.Dialer": true, "(*crypto/tls.Dialer).Dial": true, "(*crypto/tls.Dialer).DialContext": true,
	"crypto/tls.Listen": true, "github.com/caddyserver/certmagic.NewACMEIssuer": true,
}

// sysDenied are the system calls, of syscall and x/sys/unix, that make,
// bind, connect, listen or send on a socket.
var sysDenied = map[string]bool{
	"Socket": true, "Socketpair": true, "Bind": true, "Connect": true, "Listen": true,
	"Sendto": true, "Sendmsg": true, "SendmsgN": true, "Sendmmsg": true,
}

// withArguments are the calls listed with their arguments: the family of a
// socket, the address bound.
var withArguments = map[string]bool{"Socket": true, "Bind": true, "Listen": true}

// Proves SPEC §6 ("Proposed for phase P"): every place the code portal-blue
// links in (blue, bluecmd and every other package of this module its
// program reaches) opens a connection, binds, listens, sends or looks up a
// name, found by reading the source with its types: the tunnel to the
// gateway, by address (portal.dial, the configured dialer or a plain one
// given an IP address and port, D-11); the authority, by certmagic's
// issuer in run, through the gateway's relay alone (relayProxy, D-12); the
// challenge listener, an AF_UNIX socket bound to a path that is unlinked
// once it listens (openChallengeListener, D-5); the start-up self-test,
// one UDP datagram from a socket bound to nothing (sendProbe, D-14); a
// service's socket, only through its walked descriptor (sockpath's
// Connect, an AF_UNIX dial of /proc/self/fd); a service's port, only
// through the forwarder's dialer for ports, which a machine set up without
// --allow-ports does not have (dialLoopback, D-4:
// TestSocketsOnlyNoLoopbackDial and TestRunSocketsOnlyAndUnconfined); the
// forwarder's own HTTP client, whose transport has that dialer; and the
// authority, directly, only from setup and wildcard-issuer
// (authorityHTTPClient). What is listed: every object of package net that
// is not an address, an error, an open connection's or a pure function
// (netAllowed), so name lookups (net.Lookup*, a net.Resolver) and dialers
// are; HTTP's package-level Get, Post, Head, DefaultClient and
// DefaultTransport and a client's requests; TLS's dials; the socket system
// calls; and every field named Dial… or Listen…, through which a dial is
// made indirectly. Each is listed where it is referred to, called or not,
// so that a dial function taken as a value is listed too. A new one fails
// this test until it is listed here.
//
// Proves SPEC §6 ("Proposed for phase P"): blue never binds or listens on
// an AF_INET or AF_INET6 socket (D-5): every socket it makes itself is
// AF_UNIX, or the self-test's datagram socket, which is never bound; no
// bind is of an address other than a Unix one; and no listener comes from
// the net package. The arguments of each socket and bind call are part of
// the list, so that one of another family fails the test.
func TestEveryDialListed(t *testing.T) {
	want := []string{
		"blue/certs.go:(*magic).newConfig:field ListenHost",
		"blue/certs.go:(*magic).newConfig:github.com/caddyserver/certmagic.NewACMEIssuer",
		"blue/challenge.go:openChallengeListener:unix.Bind(fd, &unix.SockaddrUnix{Name: path})",
		"blue/challenge.go:openChallengeListener:unix.Listen(fd, 1)",
		"blue/challenge.go:openChallengeListener:unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)",
		"blue/portal.go:(*portal).dial:(*net.Dialer).DialContext",
		"blue/portal.go:(*portal).dial:field DialContext",
		"blue/portal.go:(*portal).dial:net.Dialer",
		"blue/probe.go:sendProbe:golang.org/x/sys/unix.Sendto",
		"blue/probe.go:sendProbe:unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)",
		"blue/proxy.go:dialLoopback:(*net.Dialer).DialContext",
		"blue/proxy.go:dialLoopback:net.Dialer",
		"blue/proxy.go:newForwarder:field DialContext",
		"blue/setup.go:authorityHTTPClient:(*net.Dialer).DialContext",
		"blue/setup.go:authorityHTTPClient:field DialContext",
		"blue/setup.go:authorityHTTPClient:net.Dialer",
		"blue/setup.go:authorityHTTPClient:net/http.Client",
		"bluecmd/bluecmd.go:cmdRun:field Dial",
		"bluecmd/bluecmd.go:cmdRun:field DialContext",
		"sockpath/sockpath.go:(*Opened).Connect:(*net.Dialer).DialContext",
		"sockpath/sockpath.go:(*Opened).Connect:net.Dialer",
	}
	got, calls := runReferences(t)
	if !slices.Equal(got, want) {
		t.Fatalf("the dials, binds, listeners, sends and lookups of what portal-blue links in:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, call := range calls {
		g := call[1]
		switch {
		case strings.Contains(g, "AF_INET"), strings.Contains(g, "SockaddrInet"):
			t.Errorf("%s: a socket or bind of an internet family", call[0]+g)
		case strings.HasPrefix(g, "unix.Bind(") && !strings.Contains(g, "SockaddrUnix"):
			t.Errorf("%s: a bind of an address that is not a Unix one", call[0]+g)
		case strings.HasPrefix(g, "unix.Listen(") && call[0] != "blue/challenge.go:openChallengeListener:":
			t.Errorf("%s: a listener other than the challenge listener", call[0]+g)
		}
	}
	for _, g := range got {
		if strings.Contains(g, ":net.Listen") || strings.Contains(g, "(*net.ListenConfig)") {
			t.Errorf("%s: a listener from the net package", g)
		}
	}
}

// listedPackage is what go list says of a package.
type listedPackage struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Export     string
}

// runReferences reads, with their types, the non-test sources of every
// package of this module that portal-blue links in, and returns each
// reference to a listed object, as "<package>/<file>:<function>:<object>"
// sorted and without repeats, and the calls listed with their arguments as
// pairs of "<package>/<file>:<function>:" and the call's text.
func runReferences(t *testing.T) ([]string, [][2]string) {
	t.Helper()
	// `go test` puts its own toolchain's directory first on the PATH. The
	// program is built without cgo; so is what is read.
	cmd := exec.Command("go", "list", "-deps", "-export", "-json=ImportPath,Dir,GoFiles,Export", modulePath+"/cmd/portal-blue")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	exports := make(map[string]string)
	var ours []listedPackage
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p listedPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		exports[p.ImportPath] = p.Export
		if strings.HasPrefix(p.ImportPath, modulePath+"/") {
			ours = append(ours, p)
		}
	}
	if len(ours) < 3 {
		t.Fatalf("go list found %d packages of this module", len(ours))
	}
	fset := token.NewFileSet()
	imp := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		f, ok := exports[path]
		if !ok || f == "" {
			return nil, errors.New("no export data for " + path)
		}
		return os.Open(f)
	})
	var got []string
	var calls [][2]string
	seen := make(map[string]bool)
	for _, p := range ours {
		short := strings.TrimPrefix(strings.TrimPrefix(p.ImportPath, modulePath+"/"), "internal/")
		var files []*ast.File
		for _, name := range p.GoFiles {
			f, err := parser.ParseFile(fset, filepath.Join(p.Dir, name), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		info := &types.Info{Uses: make(map[*ast.Ident]types.Object)}
		if _, err := (&types.Config{Importer: imp}).Check(p.ImportPath, fset, files, info); err != nil {
			t.Fatalf("%s: %v", p.ImportPath, err)
		}
		for i, f := range files {
			file := short + "/" + p.GoFiles[i]
			for _, decl := range f.Decls {
				where := file + ":" + declName(decl) + ":"
				handled := make(map[*ast.Ident]bool)
				ast.Inspect(decl, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					s, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || !withArguments[s.Sel.Name] || !isSyscall(info.Uses[s.Sel]) {
						return true
					}
					handled[s.Sel] = true
					text := nodeText(t, fset, call)
					calls = append(calls, [2]string{where, text})
					add(&got, seen, where+text)
					return true
				})
				ast.Inspect(decl, func(n ast.Node) bool {
					id, ok := n.(*ast.Ident)
					if !ok || handled[id] {
						return true
					}
					if what := listed(info.Uses[id]); what != "" {
						add(&got, seen, where+what)
					}
					return true
				})
			}
		}
	}
	slices.Sort(got)
	return got, calls
}

func add(got *[]string, seen map[string]bool, s string) {
	if !seen[s] {
		seen[s] = true
		*got = append(*got, s)
	}
}

// listed is how a reference to obj is listed, or "" if it is not.
func listed(obj types.Object) string {
	if obj == nil {
		return ""
	}
	if v, ok := obj.(*types.Var); ok && v.IsField() {
		if strings.HasPrefix(v.Name(), "Dial") || strings.HasPrefix(v.Name(), "Listen") {
			return "field " + v.Name()
		}
		return ""
	}
	if obj.Pkg() == nil {
		return ""
	}
	name := obj.Pkg().Path() + "." + obj.Name()
	if f, ok := obj.(*types.Func); ok {
		if f.Signature().Recv() != nil {
			name = f.FullName()
		}
	}
	switch {
	case obj.Pkg().Path() == "net":
		if f, ok := obj.(*types.Func); ok && f.Signature().Recv() != nil {
			if netAllowedMethod(name) {
				return ""
			}
			return name
		}
		if netAllowed[name] {
			return ""
		}
		return name
	case isSyscall(obj):
		return name
	case otherDenied[name]:
		return name
	}
	return ""
}

// isSyscall reports whether obj is one of sysDenied's system calls.
func isSyscall(obj types.Object) bool {
	if obj == nil || obj.Pkg() == nil {
		return false
	}
	p := obj.Pkg().Path()
	return (p == "syscall" || p == "golang.org/x/sys/unix") && sysDenied[obj.Name()]
}

// declName is the name of a declaration as the list spells it: a function,
// a method with its receiver, or "<var>" for anything else.
func declName(decl ast.Decl) string {
	fd, ok := decl.(*ast.FuncDecl)
	if !ok {
		return "<var>"
	}
	fn := fd.Name.Name
	if fd.Recv != nil && len(fd.Recv.List) == 1 {
		fn = exprText(fd.Recv.List[0].Type) + "." + fn
		if strings.HasPrefix(fn, "*") {
			fn = "(" + strings.Replace(fn, ".", ").", 1)
		}
	}
	return fn
}

// nodeText is the source text of n, as gofmt prints it.
func nodeText(t *testing.T, fset *token.FileSet, n ast.Node) string {
	t.Helper()
	var b strings.Builder
	if err := printer.Fprint(&b, fset, n); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// exprText is a short spelling of an expression of the forms a receiver
// takes: names, selectors and pointers to them.
func exprText(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprText(x.X) + "." + x.Sel.Name
	case *ast.StarExpr:
		return "*" + exprText(x.X)
	case *ast.UnaryExpr:
		return exprText(x.X)
	case *ast.CallExpr:
		return exprText(x.Fun) + "()"
	}
	return "?"
}
