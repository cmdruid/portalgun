package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

const within = 10 * time.Second

func sockPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ctl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "control.sock")
}

func sampleNames() *Names {
	return &Names{
		Tunnel: TunnelUp,
		Grant:  &Grant{Serial: 3, Signed: 1_800_000_000, Expires: 1_800_100_000},
		Names: []Name{
			{Name: "app.example.test", Mode: "open", Port: 8080, Served: true, Certificate: CertificateValid, Expires: 1_800_200_000},
			{Name: "wiki.example.test", Mode: "link", Port: 8081, Certificate: CertificateNone},
		},
	}
}

func namesHandler(t *testing.T) Handler {
	return func(_ Caller, r Request) []byte {
		if r.Kind != RequestNames {
			t.Errorf("request kind %v", r.Kind)
			return nil
		}
		b, err := sampleNames().Marshal()
		if err != nil {
			t.Error(err)
		}
		return b
	}
}

func listen(t *testing.T, cfg Config) *Server {
	t.Helper()
	if cfg.Path == "" {
		cfg.Path = sockPath(t)
	}
	if cfg.Handler == nil {
		cfg.Handler = namesHandler(t)
	}
	s, err := Listen(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func call(t *testing.T, path string, req []byte) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	out, err := Call(ctx, path, req)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func wantRefusal(t *testing.T, out []byte, reason string) {
	t.Helper()
	r, err := ParseRefusal(out)
	if err != nil {
		t.Fatalf("answer is not a refusal (%d bytes)", len(out))
	}
	if r.Refused != reason {
		t.Fatalf("refused %q; want %q", r.Refused, reason)
	}
}

func dialRaw(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// readAllWithin reads c to its end, failing the test if that takes longer
// than within.
func readAllWithin(t *testing.T, c net.Conn) []byte {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(within))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("reading: %v", err)
	}
	return b
}

func TestParseRequest(t *testing.T) {
	for _, tc := range []struct {
		in string
		ok bool
	}{
		// Proves SPEC §10: the names request in its one spelling is accepted.
		{`{"request":"names"}`, true},
		// Proves SPEC §10: a second spelling, with space, is refused.
		{`{"request": "names"}`, false},
		// Proves SPEC §10: a trailing line feed is refused.
		{"{\"request\":\"names\"}\n", false},
		// Proves SPEC §10: an escaped spelling of the same string is refused.
		{`{"request":"n` + `\` + `u0061mes"}`, false},
		// Proves SPEC §10: an extra field is refused.
		{`{"request":"names","x":1}`, false},
		// Proves SPEC §10: a repeated field is refused.
		{`{"request":"names","request":"names"}`, false},
		// Proves SPEC §10: no request but names exists.
		{`{"request":"map"}`, false},
		// Proves SPEC §6 ("Proposed for phase N"): blue makes no link: the link requests are gone.
		{`{"request":"link-new","name":"wiki.example.test","ttl":1,"uses":1,"session":43200,"idle":7200,"payload":""}`, false},
		{`{"request":"link-list","name":"wiki.example.test"}`, false},
		{`{"request":"link-revoke-all","name":"wiki.example.test"}`, false},
		// Proves SPEC §6 ("Proposed for phase N"): blue makes no key: the key requests are gone.
		{`{"request":"key-new","name":"wiki.example.test","ttl":0,"payload":""}`, false},
		{`{"request":"key-list","name":"wiki.example.test"}`, false},
		{`{"request":"key-revoke-all","name":"wiki.example.test"}`, false},
		// Proves SPEC §10: an empty request is refused.
		{``, false},
		// Proves SPEC §10: a request over 4 KiB is refused.
		{`{"request":"names"}` + strings.Repeat(" ", MaxRequest), false},
	} {
		_, err := ParseRequest([]byte(tc.in))
		if (err == nil) != tc.ok {
			t.Errorf("%q: err %v; want ok=%v", tc.in, err, tc.ok)
		}
	}
}

func TestNamesSpelling(t *testing.T) {
	b, err := sampleNames().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	n, err := ParseNames(b)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := n.Marshal()
	if !bytes.Equal(again, b) {
		t.Fatal("round trip changed the answer")
	}
	empty, err := (&Names{Tunnel: TunnelDown, Names: []Name{}}).Marshal()
	if err != nil || string(empty) != `{"tunnel":"down","grant":null,"names":[]}` {
		t.Fatalf("empty answer %s, %v", empty, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Names)
	}{
		// Proves SPEC §10: the tunnel is up or down, nothing else.
		{"tunnel", func(n *Names) { n.Tunnel = "sideways" }},
		// Proves SPEC §10: names are strictly ascending.
		{"order", func(n *Names) { n.Names[0], n.Names[1] = n.Names[1], n.Names[0] }},
		// Proves SPEC §10: a name that is not a valid name is refused.
		{"bad name", func(n *Names) { n.Names[0].Name = "App.example.test\x1b[2J" }},
		// Proves SPEC §10: the mode is open or link.
		{"mode", func(n *Names) { n.Names[0].Mode = "closed" }},
		// Proves SPEC §10: a port is at most 65535.
		{"port", func(n *Names) { n.Names[0].Port = 70000 }},
		// Proves SPEC §10: a valid certificate has an expiry time.
		{"valid without expiry", func(n *Names) { n.Names[0].Expires = 0 }},
		// Proves SPEC §10: no certificate has no expiry time.
		{"none with expiry", func(n *Names) { n.Names[1].Expires = 5 }},
		// Proves SPEC §10: a grant expires after it was signed.
		{"grant times", func(n *Names) { n.Grant.Expires = n.Grant.Signed }},
		// Proves SPEC §10: the list of names is never null.
		{"null names", func(n *Names) { n.Names = nil }},
	} {
		n := sampleNames()
		tc.edit(n)
		if _, err := n.Marshal(); err == nil {
			t.Errorf("%s: Marshal accepted it", tc.name)
		}
	}
	// Proves SPEC §10: an answer in another spelling is refused.
	if _, err := ParseNames(append([]byte(" "), b...)); err == nil {
		t.Error("ParseNames accepted a leading space")
	}
}

// Proves SPEC §10: one request, one answer; the names request is answered
// with what the handler returned.
func TestServerAnswers(t *testing.T) {
	s := listen(t, Config{})
	out := call(t, s.Path(), NamesRequest())
	n, err := ParseNames(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Names) != 2 || n.Names[0].Name != "app.example.test" {
		t.Fatalf("answer %+v", n)
	}
	// Proves SPEC §10: anything but the accepted spelling gets a fixed
	// refusal, which does not repeat it.
	out = call(t, s.Path(), []byte(`{"request":"secret-text"}`))
	wantRefusal(t, out, ReasonNotUnderstood)
	if bytes.Contains(out, []byte("secret-text")) {
		t.Fatal("refusal repeats the request")
	}
}

// Proves SPEC §10 (Proposed, §9): an answer is at most 256 kB; a handler
// whose answer is larger, or that has none, makes a fixed refusal.
func TestServerAnswerLimit(t *testing.T) {
	big := listen(t, Config{Handler: func(Caller, Request) []byte { return bytes.Repeat([]byte("a"), MaxAnswer+1) }})
	wantRefusal(t, call(t, big.Path(), NamesRequest()), ReasonNoAnswer)
	none := listen(t, Config{Handler: func(Caller, Request) []byte { return nil }})
	wantRefusal(t, call(t, none.Path(), NamesRequest()), ReasonNoAnswer)
	exact := listen(t, Config{Handler: func(Caller, Request) []byte { return bytes.Repeat([]byte("a"), MaxAnswer) }})
	if out := call(t, exact.Path(), NamesRequest()); len(out) != MaxAnswer {
		t.Fatalf("answer of %d bytes; want %d", len(out), MaxAnswer)
	}
}

// Proves SPEC §10 (Proposed, §9): the client reads at most 256 kB of an
// answer and refuses a longer one.
func TestCallAnswerLimit(t *testing.T) {
	path := sockPath(t)
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(bytes.Repeat([]byte("a"), MaxAnswer+10))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if _, err := Call(ctx, path, NamesRequest()); !errors.Is(err, ErrAnswer) {
		t.Fatalf("%v; want ErrAnswer", err)
	}
	// Proves SPEC §10: the client sends no request over 4 KiB.
	if _, err := Call(ctx, path, bytes.Repeat([]byte("a"), MaxRequest+1)); !errors.Is(err, ErrRequest) {
		t.Fatalf("%v; want ErrRequest", err)
	}
}

// Proves SPEC §10: a request over 4 KiB is refused with a fixed answer; one
// of exactly 4 KiB is read whole and judged.
func TestOversizeRequest(t *testing.T) {
	s := listen(t, Config{})
	c := dialRaw(t, s.Path())
	if _, err := c.Write(bytes.Repeat([]byte("a"), MaxRequest+1)); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWrite()
	wantRefusal(t, readAllWithin(t, c), ReasonTooLarge)

	wantRefusal(t, call(t, s.Path(), bytes.Repeat([]byte("a"), MaxRequest)), ReasonNotUnderstood)
}

// Proves SPEC §10: a caller that has not finished sending in its time is
// dropped without an answer, and others are still served.
func TestSlowCallerDropped(t *testing.T) {
	s := listen(t, Config{ReadTimeout: 50 * time.Millisecond})
	c := dialRaw(t, s.Path())
	if _, err := c.Write([]byte(`{"request"`)); err != nil {
		t.Fatal(err)
	}
	if b := readAllWithin(t, c); len(b) != 0 {
		t.Fatalf("slow caller got %d bytes", len(b))
	}
	if _, err := ParseNames(call(t, s.Path(), NamesRequest())); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §10: at most sixteen callers are served at once; the
// seventeenth is closed at once, and a place freed is served again.
func TestSeventeenthClosed(t *testing.T) {
	// Sixteen accounts, one caller each: one account alone holds at most
	// two places (TestEightAccountsFillSixteen).
	p := newPlayers(t, 4242)
	s := listen(t, Config{Caller: p.caller, ReadTimeout: time.Minute})
	var held []*net.UnixConn
	for i := range DefaultMaxConns {
		held = append(held, p.mustDial(t, s.Path(), 3000+i))
	}
	// Callers are accepted in the order they connected, so by the time the
	// seventeenth is accepted the sixteen hold every place.
	c := p.mustDial(t, s.Path(), 3100)
	if b := readAllWithin(t, c); len(b) != 0 {
		t.Fatalf("seventeenth caller got %d bytes", len(b))
	}
	held[0].Close()
	testutil.Eventually(t, within, "a freed place is served", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), within)
		defer cancel()
		out, err := Call(ctx, s.Path(), NamesRequest())
		return err == nil && len(out) > 0
	})
}

// Proves SPEC §6: the socket admits root, the service's own account and its
// group, and nobody else: its file is mode 0660 whatever the umask, and no
// temporary name is left beside it.
func TestSocketMode(t *testing.T) {
	old := syscall.Umask(0)
	path := sockPath(t)
	s, err := Listen(Config{Path: path, Handler: namesHandler(t)})
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&fs.ModeSocket == 0 || info.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v; want a socket with 0660", info.Mode())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Gid) != os.Getegid() || int(st.Uid) != os.Geteuid() {
		t.Fatal("socket file does not belong to the service's own account and group")
	}
	ents, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 {
		t.Fatalf("%d entries beside the socket; want none", len(ents)-1)
	}
	if _, err := ParseNames(call(t, path, NamesRequest())); err != nil {
		t.Fatal(err)
	}
	// Proves SPEC §10: the socket file is removed when the service stops.
	s.Close()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("socket left after Close")
	}
}

// Proves SPEC §10: a socket left by an earlier run, on which nothing
// answers, is replaced.
func TestStaleSocketReplaced(t *testing.T) {
	path := sockPath(t)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("no stale socket to test with")
	}
	s := listen(t, Config{Path: path})
	if _, err := ParseNames(call(t, s.Path(), NamesRequest())); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §10: a socket on which another service answers is not
// replaced; the second service refuses to start, and the first goes on.
func TestLiveSocketRefused(t *testing.T) {
	first := listen(t, Config{})
	if _, err := Listen(Config{Path: first.Path(), Handler: namesHandler(t)}); !errors.Is(err, ErrInUse) {
		t.Fatalf("%v; want ErrInUse", err)
	}
	if _, err := ParseNames(call(t, first.Path(), NamesRequest())); err != nil {
		t.Fatal(err)
	}
}

// Proves SPEC §10: something at the socket's path that is not a socket is
// left alone, and the service refuses to start.
func TestNotSocketLeftAlone(t *testing.T) {
	path := sockPath(t)
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(Config{Path: path, Handler: namesHandler(t)}); !errors.Is(err, ErrNotSocket) {
		t.Fatalf("%v; want ErrNotSocket", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "keep" {
		t.Fatal("file at the path was changed")
	}
}

// Proves SPEC §10 (Proposed, §9): the socket is not made in a directory
// that another account could write without the sticky bit, where it could
// put its own socket in the service's place.
func TestExposedDirectoryRefused(t *testing.T) {
	path := sockPath(t)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(Config{Path: path, Handler: namesHandler(t)}); !errors.Is(err, ErrExposedDir) {
		t.Fatalf("%v; want ErrExposedDir", err)
	}
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	s, err := Listen(Config{Path: path, Handler: namesHandler(t)})
	if err != nil {
		t.Fatalf("sticky directory: %v", err)
	}
	s.Close()
}

// Proves SPEC §10: Call reports a missing service as such.
func TestCallNoService(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if _, err := Call(ctx, sockPath(t), NamesRequest()); !errors.Is(err, ErrNoService) {
		t.Fatalf("%v; want ErrNoService", err)
	}
}
