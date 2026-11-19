package blue

import (
	"go/ast"
	"go/parser"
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
	"FileListener": true, "FileConn": true,
}

// Proves SPEC §6 ("Proposed for phase P"): every place blue's own code
// opens a connection, binds or listens, found by reading its source: the
// tunnel to the gateway (portal.dial, the configured dialer or a plain
// one, and tunnel.Dial, the tunnel's handshake on that connection); the
// authority, by certmagic's issuer in run; a service's socket, only through its walked descriptor
// (socketDialer, sockpath's Connect); a service's port, only through the
// forwarder's dialer for ports, which a machine set up without
// --allow-ports does not have (dialLoopback, D-4: TestSocketsOnlyNoLoopbackDial
// and TestRunSocketsOnlyAndUnconfined); the authority, only from setup and
// wildcard-issuer (authorityHTTPClient); and the loopback port held, bound
// and never listening, until stage (iii) removes it (holdPort, D-5). A new
// one fails this test until it is listed here.
func TestEveryDialListed(t *testing.T) {
	want := []string{
		"certs.go:(*magic).newConfig:certmagic.NewACMEIssuer",
		"hold.go:holdPort:unix.Bind",
		"hold.go:holdPort:unix.Socket",
		"portal.go:(*portal).dial:d.DialContext",
		"portal.go:(*portal).dial:p.cfg.DialContext",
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
						got = append(got, file+":"+fn+":"+exprText(s.X)+"."+s.Sel.Name)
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
