package redcmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/push"
	"github.com/cmdruid/portalgun/internal/signed"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const zoneName = "example.test"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// run calls Run with no input and returns the status and what was printed.
func run(ctx context.Context, getenv func(string) string, stdin string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(ctx, args, getenv, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func newAdmin(t *testing.T) signed.Signer {
	t.Helper()
	pem, err := signed.GenerateECDSAKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signed.ECDSASignerFromPEM(pem)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Proves SPEC §9: red init prints the tunnel key's public half on one line,
// and run again with the same arguments prints the same.
func TestInit(t *testing.T) {
	admin := newAdmin(t)
	state := filepath.Join(t.TempDir(), "state")
	args := []string{"init", "--zone", zoneName, "--admin-key", admin.Public().String(), "--state", state}
	code, out, errText := run(context.Background(), env(nil), "", args...)
	if code != 0 || errText != "" {
		t.Fatalf("init: %d %q", code, errText)
	}
	if !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 {
		t.Fatalf("output is not one line: %q", out)
	}
	key, err := signed.ParsePublicKey(signed.Ed25519, strings.TrimSuffix(out, "\n"))
	if err != nil || key.Algorithm() != signed.Ed25519 {
		t.Fatalf("not an Ed25519 key: %q %v", out, err)
	}
	code, again, _ := run(context.Background(), env(nil), "", args...)
	if code != 0 || again != out {
		t.Fatalf("second init: %d %q", code, again)
	}

	// Another zone is refused, with a line that does not repeat it.
	code, out2, errText := run(context.Background(), env(nil), "", "init", "--zone", "other-zone.test", "--admin-key", admin.Public().String(), "--state", state)
	if code == 0 || out2 != "" || strings.Contains(errText, "other-zone") || strings.Count(errText, "\n") != 1 {
		t.Fatalf("another zone: %d %q %q", code, out2, errText)
	}
}

// Proves SPEC §9, §11: run binds port 80's address at start, and an address
// it cannot bind is one fixed line and exit status 1.
func TestRunHTTPBindFailure(t *testing.T) {
	admin := newAdmin(t)
	state := filepath.Join(t.TempDir(), "state")
	if code, _, errText := run(context.Background(), env(nil), "", "init", "--zone", zoneName, "--admin-key", admin.Public().String(), "--state", state); code != 0 {
		t.Fatalf("init: %d %q", code, errText)
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	spool := filepath.Join(t.TempDir(), "spool")
	code, out, errText := run(context.Background(), env(nil), "", "run", "--state", state, "--spool", spool,
		"--listen", "127.0.0.1:0", "--listen-http", busy.Addr().String())
	if code != 1 || out != "" || errText != "portal-red: cannot listen on the address given for port 80\n" {
		t.Fatalf("run: %d %q %q", code, out, errText)
	}
}

// Proves SPEC §8: the DNS address is one IP address and a port, never all
// addresses or a name; an address that cannot be bound is found at start; each
// refusal is one fixed line, exit status 1, before anything is bound.
func TestRunDNSAddress(t *testing.T) {
	admin := newAdmin(t)
	state := filepath.Join(t.TempDir(), "state")
	if code, _, errText := run(context.Background(), env(nil), "", "init", "--zone", zoneName, "--admin-key", admin.Public().String(), "--state", state); code != 0 {
		t.Fatalf("init: %d %q", code, errText)
	}
	spool := filepath.Join(t.TempDir(), "spool")
	const bad = "portal-red: the DNS address must be one IP address and a port, not all addresses\n"
	for _, addr := range []string{":53", "0.0.0.0:53", "[::]:53", "localhost:53", "127.0.0.1", "127.0.0.1:0", "[fe80::1%lo]:53", "SECRET:53"} {
		code, out, errText := run(context.Background(), env(nil), "", "run", "--state", state, "--spool", spool,
			"--listen", "127.0.0.1:0", "--listen-http", "", "--listen-dns", addr)
		if code != 1 || out != "" || errText != bad {
			t.Errorf("%q: %d %q %q", addr, code, out, errText)
		}
	}
	busy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	code, out, errText := run(context.Background(), env(nil), "", "run", "--state", state, "--spool", spool,
		"--listen", "127.0.0.1:0", "--listen-http", "", "--listen-dns", busy.LocalAddr().String())
	if code != 1 || out != "" || errText != "portal-red: cannot listen on the address given for DNS\n" {
		t.Fatalf("busy: %d %q %q", code, out, errText)
	}
	// A good address: the service runs, and stops cleanly. The port lies
	// below the range the kernel hands out by itself, so that no other test
	// asking for any port takes it, over UDP or TCP, before run binds it.
	port, err := testutil.QuietPort()
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code, _, errText := run(ctx, env(nil), "", "run", "--state", state, "--spool", spool,
		"--listen", "127.0.0.1:0", "--listen-http", "", "--listen-dns", addr); code != 0 {
		t.Fatalf("a good address: %d %q", code, errText)
	}
}

// Proves SPEC §11: red given an empty DNS address answers no DNS and starts.
// The unit passes an empty one when there is no dns.conf.
func TestRunEmptyDNSAddress(t *testing.T) {
	admin := newAdmin(t)
	state := filepath.Join(t.TempDir(), "state")
	if code, _, errText := run(context.Background(), env(nil), "", "init", "--zone", zoneName, "--admin-key", admin.Public().String(), "--state", state); code != 0 {
		t.Fatalf("init: %d %q", code, errText)
	}
	spool := filepath.Join(t.TempDir(), "spool")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, out, errText := run(ctx, env(nil), "", "run", "--state", state, "--spool", spool,
		"--listen", "127.0.0.1:0", "--listen-http", "", "--listen-dns", "")
	if code != 0 || out != "" || strings.Contains(errText, "DNS") {
		t.Fatalf("an empty DNS address: %d %q %q", code, out, errText)
	}
}

// Proves SPEC §9: a command line that is wrong is refused with a fixed line
// that repeats none of it.
func TestUsageRefusals(t *testing.T) {
	admin := newAdmin(t).Public().String()
	secret := "SECRET-ARGUMENT"
	cases := []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{secret}, 2},
		{[]string{"init"}, 2},
		{[]string{"init", "--" + secret}, 2},
		{[]string{"init", "--zone", zoneName, "--admin-key", admin, secret}, 2},
		{[]string{"init", "--zone", secret + "!", "--admin-key", admin}, 1},
		{[]string{"init", "--zone", zoneName, "--admin-key", secret}, 1},
		{[]string{"run", "--" + secret}, 2},
		{[]string{"run", secret}, 2},
		{[]string{"receive", "--spool"}, 2},
		{[]string{"receive", "--" + secret + "=1"}, 2},
		{[]string{"receive", secret}, 2},
	}
	for _, c := range cases {
		code, out, errText := run(context.Background(), env(map[string]string{"SSH_ORIGINAL_COMMAND": secret}), secret, c.args...)
		if code != c.code || out != "" || errText == "" || strings.Contains(errText, secret) || strings.Contains(errText, "SECRET") {
			t.Errorf("%q: %d %q %q", c.args, code, out, errText)
		}
	}
}

// Proves SPEC §9: the locked account's command refuses everything but its one
// job, with one fixed line, reading nothing and creating nothing.
func TestReceiveRefusesEverythingButPush(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	for _, cmd := range []string{"push; sh", " push", "push\n", "", "scp -t /", "sh", "push x", "PUSH", "push\x00", "status ", "status;id", "STATUS", " status", "status x", "status\n"} {
		refusedReceive(t, spool, cmd)
	}
	if _, err := os.Stat(spool); !os.IsNotExist(err) {
		t.Errorf("the spool was created: %v", err)
	}
}

// refusedReceive runs receive with cmd as the command SSH recorded, and
// checks that it is refused with one fixed line, having read nothing and
// written nothing.
func refusedReceive(t *testing.T, spool, cmd string) {
	t.Helper()
	{
		in := &readFlag{}
		var out, errb bytes.Buffer
		code := Run(context.Background(), []string{"receive", "--spool", spool}, env(map[string]string{"SSH_ORIGINAL_COMMAND": cmd}), in, &out, &errb)
		if code == 0 || out.Len() != 0 || in.read {
			t.Errorf("%q: %d, %d bytes out, read=%v", cmd, code, out.Len(), in.read)
		}
		if strings.Count(errb.String(), "\n") != 1 || strings.Contains(errb.String(), "scp") || strings.Contains(errb.String(), "id") {
			t.Errorf("%q: stderr %q", cmd, errb.String())
		}
	}
}

func TestReceivePushNamesWhatItReplaces(t *testing.T) {
	hash := push.FileHash([]byte("a statement"))
	for _, cmd := range []string{
		// Proves SPEC §10: the bare word push, which names nothing it replaces, is refused and nothing is created in the spool.
		"push",
		// Proves SPEC §10: two spaces after push are refused and nothing is created in the spool.
		"push  none",
		// Proves SPEC §10: a trailing space is refused and nothing is created in the spool.
		"push none ",
		// Proves SPEC §10: none has one spelling; NONE is refused and nothing is created in the spool.
		"push NONE",
		// Proves SPEC §10: a second command after what a push replaces is refused and nothing is created in the spool.
		"push any; id",
		// Proves SPEC §10: a hash of 42 characters is refused and nothing is created in the spool.
		"push " + hash[:42],
		// Proves SPEC §10: a hash of 44 characters is refused and nothing is created in the spool.
		"push " + hash + "A",
	} {
		spool := filepath.Join(t.TempDir(), "spool")
		refusedReceive(t, spool, cmd)
		if _, err := os.Stat(spool); !os.IsNotExist(err) {
			t.Errorf("%q: the spool was created: %v", cmd, err)
		}
	}
}

type readFlag struct{ read bool }

func (r *readFlag) Read([]byte) (int, error) { r.read = true; return 0, os.ErrClosed }

// Proves SPEC §9, §10: init, run and receive together: a file the admin
// signed, handed to `receive` as the locked account would, is accepted by the
// running service, which answers on standard output.
func TestRoundTrip(t *testing.T) {
	admin := newAdmin(t)
	state := filepath.Join(t.TempDir(), "state")
	spool := filepath.Join(t.TempDir(), "spool")
	code, out, errText := run(context.Background(), env(nil), "", "init", "--zone", zoneName, "--admin-key", admin.Public().String(), "--state", state)
	if code != 0 {
		t.Fatalf("init: %d %q", code, errText)
	}
	redKey, err := signed.ParsePublicKey(signed.Ed25519, strings.TrimSpace(out))
	if err != nil {
		t.Fatal(err)
	}
	file := pushedFile(t, admin, redKey)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var runErr bytes.Buffer
	go func() {
		done <- Run(ctx, []string{"run", "--state", state, "--spool", spool, "--listen", "127.0.0.1:0", "--listen-http", ""}, env(nil), strings.NewReader(""), &bytes.Buffer{}, &runErr)
	}()

	code, answer, errText := run(ctx, env(map[string]string{"SSH_ORIGINAL_COMMAND": "push none"}), string(file), "receive", "--spool", spool)
	if code != 0 || errText != "" {
		t.Fatalf("receive: %d %q", code, errText)
	}
	a, err := push.ParseAnswer([]byte(answer))
	if err != nil || a.Result != push.Accepted || len(a.LeftOut) != 0 || a.File != push.FileHash(file) {
		t.Fatalf("answer %q: %v %+v", answer, err, a)
	}
	st, err := os.ReadFile(filepath.Join(state, "pushed"))
	if err != nil || !bytes.Equal(st, file) {
		t.Fatalf("state holds %d bytes: %v", len(st), err)
	}

	cancel()
	select {
	case c := <-done:
		if c != 0 {
			t.Errorf("run exited %d: %s", c, runErr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop")
	}
	if strings.Contains(runErr.String(), "example.test") {
		t.Errorf("the log repeats a name: %s", runErr.String())
	}
}

// pushedFile signs a statement for redKey and one grant, and returns the file.
func pushedFile(t *testing.T, admin signed.Signer, redKey signed.PublicKey) []byte {
	t.Helper()
	// Signed now, as the admin signs: red judges a file by its clock, here
	// the machine's (SPEC §10).
	now := time.Now().Unix()
	expires := now + 30*24*3600
	st, err := (&grant.Statement{Format: grant.Format, Tunnel: "tunnel." + zoneName, TunnelKey: redKey.String(), Serial: 1, Signed: now, Expires: expires}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	stEnv, err := signed.Seal(signed.Statement, st, admin)
	if err != nil {
		t.Fatal(err)
	}
	_, pk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ps, err := signed.Ed25519Signer(pk)
	if err != nil {
		t.Fatal(err)
	}
	g, err := (&grant.Grant{
		Format: grant.Format, Portal: "p", PortalKey: ps.Public().String(),
		Tunnel: "tunnel." + zoneName, Serial: 1, Signed: now, Expires: expires, CredentialsUntil: grant.CredentialsUntil(now, expires),
		Entries: []grant.Entry{{Kind: grant.KindStatic, Name: "a." + zoneName, Access: grant.AccessOpen, Port: 8080}},
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	gEnv, err := signed.Seal(signed.Grant, g, admin)
	if err != nil {
		t.Fatal(err)
	}
	f, err := grant.MarshalPushed(stEnv, [][]byte{gEnv})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// Proves SPEC §9: `receive` with the command status, against a running
// service, prints a document ParseStatus accepts: an empty list before a
// file is pushed, and the file's machine after; it reads nothing from standard
// input and prints nothing to standard error.
func TestReceiveStatus(t *testing.T) {
	admin := newAdmin(t)
	state := filepath.Join(t.TempDir(), "state")
	spool := filepath.Join(t.TempDir(), "spool")
	code, out, errText := run(context.Background(), env(nil), "", "init", "--zone", zoneName, "--admin-key", admin.Public().String(), "--state", state)
	if code != 0 {
		t.Fatalf("init: %d %q", code, errText)
	}
	redKey, err := signed.ParsePublicKey(signed.Ed25519, strings.TrimSpace(out))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, []string{"run", "--state", state, "--spool", spool, "--listen", "127.0.0.1:0", "--listen-http", ""}, env(nil), strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{})
	}()
	statusEnv := env(map[string]string{"SSH_ORIGINAL_COMMAND": "status"})

	in := &readFlag{}
	var doc, errb bytes.Buffer
	code = Run(ctx, []string{"receive", "--spool", spool}, statusEnv, in, &doc, &errb)
	if code != 0 || errb.Len() != 0 || in.read {
		t.Fatalf("status: %d %q read=%v", code, errb.String(), in.read)
	}
	st, err := push.ParseStatus(doc.Bytes())
	if err != nil || len(st.Portals) != 0 {
		t.Fatalf("before a push: %v %+v", err, st)
	}

	file := pushedFile(t, admin, redKey)
	code, _, errText = run(ctx, env(map[string]string{"SSH_ORIGINAL_COMMAND": "push none"}), string(file), "receive", "--spool", spool)
	if code != 0 {
		t.Fatalf("push: %d %q", code, errText)
	}
	code, text, errText := run(ctx, statusEnv, "", "receive", "--spool", spool)
	if code != 0 || errText != "" {
		t.Fatalf("status: %d %q", code, errText)
	}
	st, err = push.ParseStatus([]byte(text))
	if err != nil || len(st.Portals) != 1 || st.Portals[0].Connected || len(st.Portals[0].Report) != 0 {
		t.Fatalf("after a push: %v %+v", err, st)
	}

	cancel()
	select {
	case c := <-done:
		if c != 0 {
			t.Errorf("run exited %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not stop")
	}
}

// Proves SPEC §12: red init again with --new-key prints a new tunnel key and keeps it, and without it nothing changes; on a fresh directory --new-key is a plain init.
func TestInitNewKey(t *testing.T) {
	admin := newAdmin(t)
	state := filepath.Join(t.TempDir(), "state")
	args := []string{"init", "--zone", zoneName, "--admin-key", admin.Public().String(), "--state", state}
	code, first, errText := run(context.Background(), env(nil), "", append(args, "--new-key")...)
	if code != 0 || errText != "" {
		t.Fatalf("fresh --new-key: %d %q", code, errText)
	}
	if code, again, _ := run(context.Background(), env(nil), "", args...); code != 0 || again != first {
		t.Fatalf("plain init after a fresh --new-key: %d %q", code, again)
	}
	code, second, errText := run(context.Background(), env(nil), "", append(args, "--new-key")...)
	if code != 0 || errText != "" || second == first || strings.Count(second, "\n") != 1 {
		t.Fatalf("--new-key again: %d %q %q", code, second, errText)
	}
	if _, err := signed.ParsePublicKey(signed.Ed25519, strings.TrimSuffix(second, "\n")); err != nil {
		t.Fatalf("not a key: %q", second)
	}
	if code, again, _ := run(context.Background(), env(nil), "", args...); code != 0 || again != second {
		t.Fatalf("plain init after --new-key: %d %q", code, again)
	}
}

// Proves SPEC §9: while another request holds the spool, receive answers a push "busy" having read nothing, and a status request exits non-zero with one fixed line.
func TestReceiveBusy(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	if err := push.EnsureSpool(spool); err != nil {
		t.Fatal(err)
	}
	// The lock file is the push package's; holding it is a request running.
	f, err := os.OpenFile(filepath.Join(spool, "lock"), os.O_RDWR|os.O_CREATE, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	in := &readFlag{}
	var out, errb bytes.Buffer
	code := Run(context.Background(), []string{"receive", "--spool", spool}, env(map[string]string{"SSH_ORIGINAL_COMMAND": "push none"}), in, &out, &errb)
	a, err := push.ParseAnswer(out.Bytes())
	if code != 0 || in.read || err != nil || a.Reason != push.ReasonBusy {
		t.Fatalf("push: %d read=%v %+v %v", code, in.read, a, err)
	}
	out.Reset()
	code = Run(context.Background(), []string{"receive", "--spool", spool}, env(map[string]string{"SSH_ORIGINAL_COMMAND": "status"}), in, &out, &errb)
	if code != 1 || out.Len() != 0 || errb.String() != "portal-red: red is busy with another request\n" {
		t.Fatalf("status: %d %q %q", code, out.String(), errb.String())
	}
}
