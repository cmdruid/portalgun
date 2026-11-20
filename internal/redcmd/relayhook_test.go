package redcmd

import (
	"flag"
	"io"
	"reflect"
	"slices"
	"testing"

	"github.com/cmdruid/portalgun/internal/red"
)

// Proves SPEC §11 ("Proposed for phase P"): the relay's test hook, which admits loopback and another port, cannot be reached from a program: run's flags are exactly the five known ones, and red's service configuration, the only thing run hands red, has no field that carries the hook (D-12.5).
func TestRelayHookUnreachable(t *testing.T) {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	runFlags(fs, &runOptions{})
	var got []string
	fs.VisitAll(func(f *flag.Flag) { got = append(got, f.Name) })
	want := []string{"listen", "listen-dns", "listen-http", "spool", "state"}
	if !slices.Equal(got, want) {
		t.Errorf("run's flags %q, want %q", got, want)
	}

	hook := reflect.TypeFor[*red.RelayTest]()
	cfg := reflect.TypeFor[red.ServiceConfig]()
	for i := 0; i < cfg.NumField(); i++ {
		if f := cfg.Field(i); f.Type == hook || f.Type == reflect.TypeFor[red.Config]() || f.Type == reflect.TypeFor[*red.Config]() {
			t.Errorf("ServiceConfig.%s can carry the relay's test hook", f.Name)
		}
	}
}
