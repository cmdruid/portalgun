package blue

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// networkCalls are the names of the calls by which a program opens a
// connection, binds or listens: the net package's, a Dialer's, the
// system calls', and the socket path package's Connect.
var networkCalls = map[string]bool{
	"Dial": true, "DialContext": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true,
	"DialTimeout": true, "Listen": true, "ListenTCP": true, "ListenUDP": true, "ListenUnix": true,
	"ListenPacket": true, "ListenConfig": true, "Socket": true, "Bind": true, "Connect": true,
	"FileListener": true, "FileConn": true, "Sendto": true, "Sendmsg": true, "SendmsgN": true,
	"WriteTo": true, "WriteToUDP": true, "WriteMsgUDP": true,
}

// Proves SPEC §6 ("Proposed for phase P"): every place blue's own code
// opens a connection, binds, listens or sends, found by reading its source:
// the tunnel to the gateway, by address (portal.dial, the configured
// dialer or a plain one given an IP address and port, D-11, and
// tunnel.Dial, the tunnel's handshake on that connection); the authority,
// by certmagic's issuer in run, through the gateway's relay alone
// (relayProxy, D-12); the challenge listener, an AF_UNIX socket bound to a
// path that is unlinked once it listens (openChallengeListener, D-5); the
// start-up self-test, one UDP datagram from a socket bound to nothing
// (sendProbe, D-14); a service's socket, only through its walked
// descriptor (socketDialer, sockpath's Connect); a service's port, only
// through the forwarder's dialer for ports, which a machine set up without
// --allow-ports does not have (dialLoopback, D-4:
// TestSocketsOnlyNoLoopbackDial and TestRunSocketsOnlyAndUnconfined); and
// the authority, directly, only from setup and wildcard-issuer
// (authorityHTTPClient). A new one fails this test until it is listed
// here.
//
// Proves SPEC §6 ("Proposed for phase P"): blue never binds or listens on
// an AF_INET or AF_INET6 socket (D-5): every socket it makes itself is
// AF_UNIX, or the self-test's datagram socket, which is never bound; no
// bind is of an address other than a Unix one; and no listener comes from
// the net package. The arguments of each socket and bind call are part of
// the list, so that one of another family fails the test.
func TestEveryDialListed(t *testing.T) {
	want := []string{
		"certs.go:(*magic).newConfig:certmagic.NewACMEIssuer",
		"challenge.go:openChallengeListener:unix.Bind(fd, &unix.SockaddrUnix{Name: path})",
		"challenge.go:openChallengeListener:unix.Listen(fd, 1)",
		"challenge.go:openChallengeListener:unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)",
		"portal.go:(*portal).dial:d.DialContext",
		"portal.go:(*portal).dial:p.cfg.DialContext",
		"probe.go:sendProbe:unix.Sendto",
		"probe.go:sendProbe:unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)",
		"proxy.go:dialLoopback:d.DialContext",
		"proxy.go:newForwarder:http.Transport.DialContext",
		"reconnect.go:(*portal).attempt:tunnel.Dial",
		"setup.go:authorityHTTPClient:http.Transport.DialContext",
		"socket.go:socketDialer.connect:o.Connect",
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, file, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			fn := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				fn = exprText(fd.Recv.List[0].Type) + "." + fn
				if strings.HasPrefix(fn, "*") {
					fn = "(" + strings.Replace(fn, ".", ").", 1)
				}
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					// A call by one of the names; and certmagic's issuer,
					// which reaches the authority itself.
					if s, ok := x.Fun.(*ast.SelectorExpr); ok && (networkCalls[s.Sel.Name] || s.Sel.Name == "NewACMEIssuer") {
						call := exprText(s.X) + "." + s.Sel.Name
						if s.Sel.Name == "Socket" || s.Sel.Name == "Bind" || s.Sel.Name == "Listen" {
							// With its arguments: the family, the
							// address bound.
							call = nodeText(t, fset, x)
						}
						got = append(got, file+":"+fn+":"+call)
					}
				case *ast.CompositeLit:
					// A transport given a dialer as a field.
					for _, el := range x.Elts {
						if kv, ok := el.(*ast.KeyValueExpr); ok {
							if k, ok := kv.Key.(*ast.Ident); ok && networkCalls[k.Name] && (strings.HasPrefix(k.Name, "Dial") || strings.HasPrefix(k.Name, "Listen")) {
								got = append(got, file+":"+fn+":"+exprText(x.Type)+"."+k.Name)
							}
						}
					}
				}
				return true
			})
		}
	}
	slices.Sort(got)
	got = slices.Compact(got)
	if !slices.Equal(got, want) {
		t.Fatalf("blue's dials, binds and listeners:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, g := range got {
		_, call, _ := strings.Cut(g[strings.Index(g, ":")+1:], ":")
		switch {
		case strings.Contains(call, "AF_INET"), strings.Contains(call, "SockaddrInet"):
			t.Errorf("%s: a socket or bind of an internet family", g)
		case strings.HasPrefix(call, "unix.Bind(") && !strings.Contains(call, "SockaddrUnix"):
			t.Errorf("%s: a bind of an address that is not a Unix one", g)
		case strings.HasPrefix(call, "net.Listen"), strings.HasPrefix(call, "unix.Listen(") && !strings.HasPrefix(g, "challenge.go:openChallengeListener:"):
			t.Errorf("%s: a listener other than the challenge listener", g)
		}
	}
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

// exprText is a short spelling of an expression of the forms the test
// above meets: names, selectors and pointers to them.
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
