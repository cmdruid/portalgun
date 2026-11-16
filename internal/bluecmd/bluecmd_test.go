package bluecmd

import (
	"bytes"
	"context"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/state"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const within = 10 * time.Second

// lockedBuffer is a buffer safe to write from the program's goroutines
// while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type result struct {
	code           int
	stdout, stderr string
}

func runMain(t *testing.T, args ...string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var out, errb lockedBuffer
	code := MainContext(ctx, args, strings.NewReader(""), &out, &errb)
	return result{code: code, stdout: out.String(), stderr: errb.String()}
}

func newInvite(t *testing.T) string {
	t.Helper()
	pemBytes, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := signed.ECDSASignerFromPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	inv := &pairing.Invite{Format: pairing.Format, Tunnel: "tunnel.example.test", AdminKey: signer.Public().String()}
	s, err := inv.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func startPebble(t *testing.T) *testutil.Pebble {
	t.Helper()
	dns, err := testutil.StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dns.Stop() })
	p, err := testutil.StartPebble(testutil.PebbleOptions{WorkDir: t.TempDir(), TLSPort: 1, DNSAddr: dns.Addr})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Stop() })
	return p
}

// pebbleRoots is the file that holds the root of the test authority's own
// HTTPS certificate.
func pebbleRoots(t *testing.T) string {
	t.Helper()
	root, err := testutil.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "bin", "pebble-certs", "pebble.minica.pem")
}

func sockPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bluecmd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "control.sock")
}

// Proves SPEC §4 "Pairing" step 2 and §9: `portal-blue setup <invite>
// --agree-tos` makes the keys and the account and prints one pairing
// string; the invite may follow the flags; run again it prints the same
// string; the roots file is remembered for `run`.
func TestInitPrintsPairingString(t *testing.T) {
	p := startPebble(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	invite := newInvite(t)
	roots := pebbleRoots(t)
	r := runMain(t, "setup", invite, "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", roots, "--caa-identity", "ca.example.test")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if strings.Count(r.stdout, "\n") != 1 || !strings.HasSuffix(r.stdout, "\n") {
		t.Fatalf("output is not one line: %q", r.stdout)
	}
	pair, err := pairing.ParsePair(strings.TrimSuffix(r.stdout, "\n"))
	if err != nil {
		t.Fatalf("pairing string: %v", err)
	}
	if pair.Authority != "ca.example.test" {
		t.Fatalf("authority %q", pair.Authority)
	}

	again := runMain(t, "setup", "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", roots, invite)
	if again.code != 0 || again.stdout != r.stdout {
		t.Fatalf("second setup: exit %d, same output %v: %s", again.code, again.stdout == r.stdout, again.stderr)
	}

	dir, err := state.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := blue.LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RootsFile != roots || cfg.Profile != "shortlived" || cfg.DirectoryURL != p.DirectoryURL {
		t.Fatalf("config %+v", cfg)
	}

	// Proves SPEC §9 (Proposed, `portal-blue setup`): another invite is
	// refused, with a fixed line.
	other := runMain(t, "setup", newInvite(t), "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", roots)
	if other.code == 0 || other.stdout != "" || !strings.Contains(other.stderr, "another invite") {
		t.Fatalf("other invite: exit %d, stderr %q", other.code, other.stderr)
	}
}

// Proves SPEC §4 "Pairing" step 2: without --agree-tos, setup opens no
// account and makes no key.
func TestInitNeedsAgreement(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	r := runMain(t, "setup", newInvite(t), "--state", stateDir, "--authority", "https://127.0.0.1:1/dir")
	if r.code == 0 || r.stdout != "" {
		t.Fatalf("exit %d, stdout %q", r.code, r.stdout)
	}
	if !strings.Contains(r.stderr, "subscriber agreement") {
		t.Fatalf("stderr %q", r.stderr)
	}
	if _, err := os.Lstat(stateDir); !os.IsNotExist(err) {
		t.Fatal("the state directory was made")
	}
}

// Proves AGENTS.md rule 2 and SPEC §9: a mangled invite is refused with a
// fixed line that does not repeat it, and nothing is made.
func TestInitMangledInvite(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	invite := newInvite(t)
	mangled := invite[:len(invite)-6] + "SECRET"
	r := runMain(t, "setup", mangled, "--agree-tos", "--state", stateDir)
	if r.code == 0 || r.stdout != "" {
		t.Fatalf("exit %d", r.code)
	}
	if strings.Contains(r.stderr, "SECRET") || strings.Contains(r.stderr, invite[20:40]) {
		t.Fatalf("stderr repeats the invite: %q", r.stderr)
	}
	if _, err := os.Lstat(stateDir); !os.IsNotExist(err) {
		t.Fatal("the state directory was made")
	}
}

// Proves SPEC §9 and AGENTS.md rule 2: a bad flag, a missing invite, an
// unknown command are answered with the fixed usage, exit 2, repeating
// nothing.
func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"SECRET-command"},
		{"setup", "--SECRET-flag", "x"},
		{"setup", "--agree-tos"},
		{"setup", "a", "b", "--agree-tos"},
		{"setup", "x", "--authority", "https://ca.example.test/", "--staging", "--agree-tos"},
		{"run", "SECRET-arg"},
		{"run", "--dial", "SECRET host:1"},
		{"portals", "--control"},
	} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || !strings.HasPrefix(r.stderr, "usage: ") {
			t.Errorf("%q: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
}

func stubNames() *control.Names {
	return &control.Names{
		Tunnel: control.TunnelUp,
		Grant:  &control.Grant{Serial: 7, Signed: 1_800_000_000, Expires: 1_802_592_000},
		Names: []control.Name{
			{Name: "app.example.test", Mode: "open", Port: 8080, Served: true, Certificate: control.CertificateValid, Expires: 1_800_518_400},
			{Name: "wiki.example.test", Mode: "link", Port: 8081, Certificate: control.CertificateNone},
			{Name: "zdoorzdoorzdoorzdoorzdoorz.example.test", Mode: "link,key", Socket: "hidden", Certificate: control.CertificateNone, Unlisted: true},
		},
		Zone: "example.test",
	}
}

// Proves SPEC §9 ("Proposed for phase L"): `portal-blue portals` asks the
// service over its control socket and prints the tunnel's state, the grant
// and each portal, with the column headed ACCESS and the access words
// public and link+key, an unlisted portal marked as such, and nothing after
// the table when the caller has no pending request (L-23).
func TestPortalsPrintsTable(t *testing.T) {
	path := sockPath(t)
	s, err := control.Listen(control.Config{Path: path, Handler: func(_ control.Caller, r control.Request) []byte {
		switch r.Kind {
		case control.RequestNames:
			b, _ := stubNames().Marshal()
			return b
		case control.RequestPending:
			b, _ := (&control.Pending{Requests: []control.PendingInfo{}}).Marshal()
			return b
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := runMain(t, "portals", "--control", path)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	flat := strings.Join(strings.Fields(r.stdout), " ")
	for _, want := range []string{"tunnel up", "serial 7", "PORTAL ACCESS DESTINATION SERVED CERTIFICATE KIND REQUEST",
		"app.example.test public 8080 yes valid until 2027-01-21T", "wiki.example.test link 8081 no none",
		"link+key socket hidden no none unlisted -", "wiki.example.test link 8081 no none - -"} {
		if !strings.Contains(flat, want) {
			t.Fatalf("output lacks %q:\n%s", want, r.stdout)
		}
	}
	for _, old := range []string{"MODE", " open ", "link,key"} {
		if strings.Contains(r.stdout, old) {
			t.Fatalf("output holds the old word %q:\n%s", old, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "requests") {
		t.Fatalf("no request is pending, but output has a requests part:\n%s", r.stdout)
	}
}

// Proves SPEC §6 ("Proposed for phase M"): after the portals, `portals`
// prints the caller's own pending requests, each with the first 8 digits of
// its identifier, the name or `unlisted`, the destination, the access word,
// the route or `-` and when it lapses; an older daemon's answer, with no
// identifier, shows `-` there; one that does not understand the request
// leaves the output as the table alone (C-5).
func TestPortalsPendingRequests(t *testing.T) {
	route := &grant.Route{Path: "/hook", Methods: []string{"GET", "POST"}, MaxBody: 5}
	shaped, _ := (&control.Pending{Requests: []control.PendingInfo{
		{Name: "", ID: "0123456789abcdef0123456789abcdef", Socket: "notes", Mode: control.ModeKey, Route: route, Expires: 1_800_604_800},
		{Name: "a.example.test", ID: "fedcba9876543210fedcba9876543210", Port: 8080, Mode: control.ModeOpen, Expires: 1_800_604_801},
	}}).Marshal()
	two, _ := (&control.Pending{Requests: []control.PendingInfo{
		{Name: "a.example.test", Port: 8080, Mode: control.ModeOpen, Expires: 1_800_604_800},
		{Name: "b.a.example.test", Port: 8081, Mode: control.ModeLink, Expires: 1_800_604_801},
	}}).Marshal()
	older, _ := (&control.Refusal{Refused: control.ReasonNotUnderstood}).Marshal()
	for _, c := range []struct {
		what    string
		pending []byte
		want    []string
		without string
	}{
		{"new-shaped", shaped, []string{"requests", "REQUEST PORTAL DESTINATION ACCESS ROUTE LAPSES",
			"01234567 unlisted socket notes key GET,POST /hook 2027-01-22T", "fedcba98 a.example.test port 8080 public - 2027-01-22T"}, ""},
		{"older daemon's pending", two, []string{"requests", "- a.example.test port 8080 public - 2027-01-22T", "- b.a.example.test port 8081 link - 2027-01-22T"}, ""},
		{"older daemon", older, nil, "requests"},
	} {
		path := sockPath(t)
		s, err := control.Listen(control.Config{Path: path, Handler: func(_ control.Caller, r control.Request) []byte {
			if r.Kind == control.RequestPending {
				return c.pending
			}
			b, _ := stubNames().Marshal()
			return b
		}})
		if err != nil {
			t.Fatal(err)
		}
		r := runMain(t, "portals", "--control", path)
		s.Close()
		if r.code != 0 {
			t.Fatalf("%s: exit %d: %s", c.what, r.code, r.stderr)
		}
		flat := strings.Join(strings.Fields(r.stdout), " ")
		for _, w := range c.want {
			if !strings.Contains(flat, w) {
				t.Errorf("%s: output lacks %q:\n%s", c.what, w, r.stdout)
			}
		}
		if c.without != "" && strings.Contains(r.stdout, c.without) {
			t.Errorf("%s: output holds %q:\n%s", c.what, c.without, r.stdout)
		}
	}
}

// Proves SPEC §6 ("Proposed for phase M"): the portals table's last column,
// REQUEST, shows the first 8 digits of the identifier of the request a
// portal was granted from, and `-` when the answer has none (C-5).
func TestPortalsShowsTheRequestOfAPortal(t *testing.T) {
	n := stubNames()
	n.Names[2].Request = "0123456789abcdef0123456789abcdef"
	path := sockPath(t)
	s, err := control.Listen(control.Config{Path: path, Handler: func(_ control.Caller, r control.Request) []byte {
		if r.Kind == control.RequestPending {
			b, _ := (&control.Pending{Requests: []control.PendingInfo{}}).Marshal()
			return b
		}
		b, _ := n.Marshal()
		return b
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	r := runMain(t, "portals", "--control", path)
	flat := strings.Join(strings.Fields(r.stdout), " ")
	if r.code != 0 || !strings.Contains(flat, "link+key socket hidden no none unlisted 01234567") || !strings.Contains(flat, "wiki.example.test link 8081 no none - -") || strings.Contains(r.stdout, "0123456789") {
		t.Fatalf("exit %d:\n%s", r.code, r.stdout)
	}
}

// Proves SPEC §9 ("Proposed for phase L"): the access words an operator
// reads and types are public, link, key and link+key; open and link,key are
// not words of the commands (L-7 and the table of words).
func TestAccessWords(t *testing.T) {
	for _, c := range []struct{ mode, word string }{
		{control.ModeOpen, "public"}, {control.ModeLink, "link"}, {control.ModeKey, "key"}, {control.ModeLinkKey, "link+key"},
	} {
		if got := accessWord(c.mode); got != c.word {
			t.Errorf("accessWord(%q) = %q; want %q", c.mode, got, c.word)
		}
		if m, ok := accessMode(c.word); !ok || m != c.mode {
			t.Errorf("accessMode(%q) = %q, %v", c.word, m, ok)
		}
	}
	for _, w := range []string{"open", "link,key", "", "Public", "public ", "static"} {
		if _, ok := accessMode(w); ok {
			t.Errorf("accessMode(%q) accepted", w)
		}
	}
}

// Proves SPEC §9: `portal-blue portals` with no service prints a fixed line
// and exits non-zero.
func TestNamesNoService(t *testing.T) {
	path := sockPath(t)
	r := runMain(t, "portals", "--control", path)
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "not running") || strings.Contains(r.stderr, path) {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
}

// Proves SPEC §9: `portal-blue run` on a state directory that was never set
// up exits non-zero with a fixed line, and makes no directory.
func TestRunNotInitialised(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "state")
	r := runMain(t, "run", "--state", missing, "--control", sockPath(t))
	if r.code != 1 || !strings.Contains(r.stderr, "run setup") || strings.Contains(r.stderr, missing) {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("run made the state directory")
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.Mkdir(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	r = runMain(t, "run", "--state", empty, "--control", sockPath(t))
	if r.code != 1 || !strings.Contains(r.stderr, "run setup") {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
}

// Proves SPEC §9 (proposed, "The notify command and blue's alarm command"):
// `portal-blue run --alarm` with a program others could have changed, or one
// not named by an absolute path, exits 1 with a fixed line that does not
// repeat it, before anything is started: no state directory, no socket.
func TestRunAlarmProgramRefused(t *testing.T) {
	dir := t.TempDir()
	open := filepath.Join(dir, "alarm-open")
	if err := os.WriteFile(open, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, prog := range []string{open, "alarm-relative", filepath.Join(dir, "missing")} {
		missing := filepath.Join(t.TempDir(), "state")
		sock := sockPath(t)
		r := runMain(t, "run", "--state", missing, "--control", sock, "--alarm", prog)
		if r.code != 1 || !strings.Contains(r.stderr, "portal-blue: the alarm program cannot be used") || strings.Contains(r.stderr, prog) {
			t.Fatalf("%s: exit %d, stderr %q", prog, r.code, r.stderr)
		}
		if strings.Count(r.stderr, "\n") != 1 {
			t.Fatalf("stderr %q; want one line", r.stderr)
		}
		if _, err := os.Lstat(missing); !os.IsNotExist(err) {
			t.Fatal("run made the state directory")
		}
		if _, err := os.Lstat(sock); !os.IsNotExist(err) {
			t.Fatal("run made the control socket")
		}
	}
}

// Proves SPEC §9 and §10: `portal-blue run` on a set-up state directory
// serves its control socket while it tries to reach red; `names` reports
// the tunnel down and no grant; what a library writes to the standard log
// becomes one fixed line; the service stops cleanly when told to, and
// removes its socket. (A run with a red and a grant is the integrator's
// end-to-end test.)
func TestRunServesControlSocket(t *testing.T) {
	p := startPebble(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	if r := runMain(t, "setup", newInvite(t), "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca.example.test"); r.code != 0 {
		t.Fatalf("setup: exit %d: %s", r.code, r.stderr)
	}

	// A red that accepts and never answers: the tunnel stays down.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	var held []net.Conn
	var heldMu sync.Mutex
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			heldMu.Lock()
			held = append(held, c)
			heldMu.Unlock()
		}
	}()
	defer func() {
		heldMu.Lock()
		for _, c := range held {
			c.Close()
		}
		heldMu.Unlock()
	}()

	path := sockPath(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- MainContext(ctx, []string{"run", "--state", stateDir, "--control", path, "--dial", silent.Addr().String()}, strings.NewReader(""), &out, &errb)
	}()

	var names result
	testutil.Eventually(t, within, "names answers", func() bool {
		names = runMain(t, "portals", "--control", path)
		return names.code == 0
	})
	if !strings.Contains(names.stdout, "tunnel  down") || !strings.Contains(names.stdout, "grant   none") {
		t.Fatalf("names:\n%s", names.stdout)
	}

	log.Print("SECRET from a library")
	testutil.Eventually(t, within, "the standard log's line", func() bool {
		return strings.Contains(errb.String(), stdLogMessage)
	})
	if strings.Contains(errb.String(), "SECRET") {
		t.Fatal("the standard log's text reached the log")
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run exit %d: %s", code, errb.String())
		}
	case <-time.After(within):
		t.Fatal("run did not stop")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("socket left after run stopped")
	}
}

// Proves SPEC §4: a machine started before red can be reached does not exit:
// it keeps trying until it is stopped, and serves `names`, with the tunnel
// down, meanwhile.
func TestRunKeepsTryingWhenRedUnreachable(t *testing.T) {
	p := startPebble(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	if r := runMain(t, "setup", newInvite(t), "--agree-tos", "--state", stateDir, "--authority", p.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca.example.test"); r.code != 0 {
		t.Fatalf("setup: exit %d: %s", r.code, r.stderr)
	}
	// An address where nothing listens.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	path := sockPath(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- MainContext(ctx, []string{"run", "--state", stateDir, "--control", path, "--dial", addr}, strings.NewReader(""), &out, &errb)
	}()

	testutil.Eventually(t, within, "three attempts to reach red", func() bool {
		return strings.Count(errb.String(), "red not reached") >= 3
	})
	select {
	case code := <-done:
		t.Fatalf("run exited with %d while red could not be reached: %s", code, errb.String())
	default:
	}
	names := runMain(t, "portals", "--control", path)
	if names.code != 0 || !strings.Contains(names.stdout, "tunnel  down") {
		t.Fatalf("names: exit %d:\n%s", names.code, names.stdout)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run exit %d: %s", code, errb.String())
		}
	case <-time.After(within):
		t.Fatal("run did not stop")
	}
}
