package bluecmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
)

const randomName = "abcdefghijkmnpq2.apps.example.test"

// Proves SPEC §5, §8 and §9: `map <random-name> <port>` sends the name and
// the port, prints the mapping on standard output and, on standard error,
// the standing warning that a service that trusts local callers is now
// exposed to the whole internet; the socket flag may come anywhere.
func TestMapCommand(t *testing.T) {
	b, _ := (&control.Mapped{Mapped: true}).Marshal()
	for _, args := range [][]string{
		{"map", randomName, "20001"},
		{"map", randomName, "20001", "--control"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return b })
		if args[len(args)-1] == "--control" {
			args = append(args, path)
		} else {
			args = append([]string{args[0], "--control", path}, args[1:]...)
		}
		r := runMain(t, args...)
		if r.code != 0 || r.stdout != "mapped "+randomName+" to port 20001\n" || r.stderr != mapWarning+"\n" {
			t.Fatalf("%q: exit %d, %q, %q", args, r.code, r.stdout, r.stderr)
		}
		g := got()
		if len(g) != 1 || g[0].Kind != control.RequestMap || g[0].Name.String() != randomName || g[0].Port != 20001 {
			t.Fatalf("sent %+v", g)
		}
	}
	if !strings.Contains(mapWarning, "trusts local callers") || !strings.Contains(mapWarning, "whole internet") {
		t.Fatal("the warning does not say what it must")
	}
}

// Proves SPEC §8 and §9: `unmap <random-name>` sends the name and prints
// that it is unmapped.
func TestUnmapCommand(t *testing.T) {
	b, _ := (&control.Unmapped{Unmapped: true}).Marshal()
	path, got := stubLinks(t, func(control.Request) []byte { return b })
	r := runMain(t, "unmap", randomName, "--control", path)
	if r.code != 0 || r.stdout != "unmapped "+randomName+"\n" || r.stderr != "" {
		t.Fatalf("exit %d, %q, %q", r.code, r.stdout, r.stderr)
	}
	if g := got(); len(g) != 1 || g[0].Kind != control.RequestUnmap || g[0].Name.String() != randomName {
		t.Fatalf("sent %+v", g)
	}
}

// Proves SPEC §9: `map` takes a name and a port, and `unmap` a name alone;
// a port outside 1 to 65535, or not written in plain digits, is a usage
// error; nothing is sent and nothing given is repeated.
func TestMapUsage(t *testing.T) {
	n := randomName
	for _, args := range [][]string{
		{"map"},
		{"map", n},
		{"map", n, "0"},
		{"map", n, "65536"},
		{"map", n, "020001"},
		{"map", n, "-1"},
		{"map", n, "SECRET"},
		{"map", n, "20001", "20002"},
		{"map", n, "20001", "--mode", "open"},
		{"unmap"},
		{"unmap", n, n},
		{"unmap", n, "20001"},
	} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		r := runMain(t, append(args, "--control", path)...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || !strings.HasPrefix(r.stderr, "usage: ") || len(got()) != 0 {
			t.Errorf("%q: exit %d, stderr %q, sent %d", args, r.code, r.stderr, len(got()))
		}
	}
	for _, u := range []string{"portal-blue map <random-name> <port>", "portal-blue unmap <random-name>"} {
		if !strings.Contains(usageLine, u) {
			t.Errorf("the usage text lacks %q", u)
		}
	}
	// Proves SPEC §9: a name that is not valid is refused before anything is sent, and not repeated.
	for _, args := range [][]string{{"map", "SECRET..test", "20001"}, {"unmap", "SECRET..test"}} {
		path, got := stubLinks(t, func(control.Request) []byte { return nil })
		r := runMain(t, append(args, "--control", path)...)
		if r.code != 1 || r.stderr != "portal-blue: the name is not a valid name\n" || len(got()) != 0 {
			t.Fatalf("%q: exit %d, %q", args, r.code, r.stderr)
		}
	}
}

// Proves SPEC §8 and §9: each refusal of `map` and `unmap` is a fixed
// sentence, exit 1, nothing on standard output; an unmapping not saved
// says that it has ended all the same and would come back on a restart.
func TestMapRefusals(t *testing.T) {
	for _, c := range []struct {
		reason string
		unmap  bool
		want   string
	}{
		{control.ReasonNotAllowed, false, mapNotAllowed},
		{control.ReasonNotAllowed, true, mapNotAllowed},
		{control.ReasonNotRandomName, false, mapNotRandom},
		{control.ReasonNotRandomName, true, mapNotRandom},
		{control.ReasonPortOutsideBlock, false, mapOutside},
		{control.ReasonPortOtherName, false, mapOtherName},
		{control.ReasonPortNotYours, false, mapPortNotMine},
		{control.ReasonNotSaved, false, mapNotSaved},
		{control.ReasonNotSaved, true, unmapNotSaved},
		{control.ReasonTooManyConns, false, "the service refused: too many connections"},
	} {
		b := refusalBytes(t, c.reason)
		path, _ := stubLinks(t, func(control.Request) []byte { return b })
		args := []string{"map", randomName, "20001", "--control", path}
		if c.unmap {
			args = []string{"unmap", randomName, "--control", path}
		}
		r := runMain(t, args...)
		if r.code != 1 || r.stdout != "" || r.stderr != "portal-blue: "+c.want+"\n" {
			t.Errorf("%s (unmap %v): exit %d, %q, %q", c.reason, c.unmap, r.code, r.stdout, r.stderr)
		}
	}
	if !strings.Contains(unmapNotSaved, "has ended") || !strings.Contains(unmapNotSaved, "restarted") {
		t.Fatal("the sentence for an unsaved unmapping does not say what it must")
	}
	// Proves SPEC §10: an answer of the wrong kind is not taken for success.
	path, _ := stubLinks(t, func(control.Request) []byte { return []byte(`{"unmapped":true}`) })
	if r := runMain(t, "map", randomName, "20001", "--control", path); r.code != 1 || r.stdout != "" {
		t.Fatalf("a wrong answer: exit %d, %q", r.code, r.stdout)
	}
	path, _ = stubLinks(t, func(control.Request) []byte { return []byte(`{"mapped":true}`) })
	if r := runMain(t, "unmap", randomName, "--control", path); r.code != 1 || r.stdout != "" {
		t.Fatalf("a wrong answer: exit %d, %q", r.code, r.stdout)
	}
}

func TestMapRefusalFor(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		// Proves SPEC §8: a caller that may not map is told only "not allowed".
		{blue.ErrMapNotAllowed, control.ReasonNotAllowed},
		// Proves SPEC §5: a name that is not random is "not a random name of this portal".
		{blue.ErrNotRandomName, control.ReasonNotRandomName},
		// Proves SPEC §5: a port outside the block is "port outside the block".
		{blue.ErrPortOutsideBlock, control.ReasonPortOutsideBlock},
		// Proves SPEC §8: a port another entry leads to is "port leads to another name".
		{blue.ErrPortOtherName, control.ReasonPortOtherName},
		// Proves SPEC §8: a port the caller's service does not take connections on is "port not yours".
		{blue.ErrPortNotYours, control.ReasonPortNotYours},
		// Proves SPEC §8: a change not saved is "could not be saved".
		{blue.ErrMapNotSaved, control.ReasonNotSaved},
	} {
		got, err := control.ParseRefusal(mapRefusalFor(c.err))
		if err != nil || got.Refused != c.want {
			t.Errorf("%v: %v %v; want %q", c.err, got, err, c.want)
		}
	}
	// Proves SPEC §10: an error blue does not name gets no answer, never its text.
	if mapRefusalFor(errors.New("SECRET")) != nil {
		t.Fatal("an unknown error was answered")
	}
}
