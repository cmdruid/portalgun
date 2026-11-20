package main

import (
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"strings"
	"testing"
)

// Proves SPEC §9: portal-red's main does nothing but call redcmd.Main with the process's arguments, environment and standard streams and exit with its status, so the program carries none of the test hooks that only test/programs set; it is the program's one file.
func TestMainOnlyCallsMain(t *testing.T) {
	onlyCallsMain(t, `package main

import (
	"os"

	"github.com/cmdruid/portalgun/internal/redcmd"
)

func main() {
	os.Exit(redcmd.Main(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}
`)
}

// onlyCallsMain checks that main.go, without its comments, is want, and
// that the directory holds no other file of the program.
func onlyCallsMain(t *testing.T, want string) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := printer.Fprint(&b, fset, f); err != nil {
		t.Fatal(err)
	}
	if got := b.String(); got != want {
		t.Fatalf("main.go, without its comments:\n%s\nwant:\n%s", got, want)
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if n := e.Name(); n != "main.go" && !strings.HasSuffix(n, "_test.go") {
			t.Errorf("%s: the program's directory holds a file besides main.go", n)
		}
	}
}
