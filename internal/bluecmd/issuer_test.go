package bluecmd

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/pairing"
	"github.com/cmdruid/portalgun/internal/testutil"
)

// initAt sets up a state directory at the test authority a and returns its
// path and pairing string.
func initAt(t *testing.T, a *testutil.Pebble) (string, *pairing.Pair) {
	t.Helper()
	stateDir := filepath.Join(t.TempDir(), "state")
	r := runMain(t, "init", newInvite(t), "--agree-tos", "--state", stateDir, "--authority", a.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca.example.test")
	if r.code != 0 {
		t.Fatalf("init: exit %d: %s", r.code, r.stderr)
	}
	pair, err := pairing.ParsePair(strings.TrimSuffix(r.stdout, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return stateDir, pair
}

// Proves SPEC §6 ("The consumer's certificate"): `portal-blue wildcard-authority --authority <url> --agree-tos` on a machine set up at a first authority opens an account at the second, prints the authority's terms on standard error, one line on standard output that carries the machine's key, the second authority's CAA name and the new account's address, and what to do next; run again it prints the same line; the first account's files are untouched.
func TestWildcardAuthorityPrintsAccountLine(t *testing.T) {
	a, b := startPebble(t), startPebble(t)
	stateDir, pair := initAt(t, a)
	firstFiles := map[string][]byte{}
	for _, f := range []string{"config.json", "account.json", "keys/account.pem", "keys/portal.pem", "keys/certificate.pem"} {
		data, err := os.ReadFile(filepath.Join(stateDir, f))
		if err != nil {
			t.Fatal(err)
		}
		firstFiles[f] = data
	}

	args := []string{"wildcard-authority", "--authority", b.DirectoryURL, "--authority-roots", pebbleRoots(t), "--caa-identity", "ca2.example.test", "--agree-tos", "--state", stateDir}
	r := runMain(t, args...)
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if strings.Count(r.stdout, "\n") != 1 || !strings.HasSuffix(r.stdout, "\n") {
		t.Fatalf("output is not one line: %q", r.stdout)
	}
	line, err := pairing.ParseWildcardAccount(strings.TrimSuffix(r.stdout, "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if line.PortalKey != pair.PortalKey || line.Authority != "ca2.example.test" || line.Account == pair.Account {
		t.Fatalf("line %+v, pair %+v", line, pair)
	}
	if !strings.Contains(r.stderr, wildcardTermsLine) || !strings.Contains(r.stderr, "portalgun blue wildcard-account") || !strings.Contains(r.stderr, "restart the service") {
		t.Fatalf("stderr %q", r.stderr)
	}
	for f, data := range firstFiles {
		now, err := os.ReadFile(filepath.Join(stateDir, f))
		if err != nil || string(now) != string(data) {
			t.Fatalf("%s changed", f)
		}
	}

	again := runMain(t, args...)
	if again.code != 0 || again.stdout != r.stdout {
		t.Fatalf("second run: exit %d, same %v: %s", again.code, again.stdout == r.stdout, again.stderr)
	}

	// Proves SPEC §6 ("The consumer's certificate"): `run` loads the second account with no new flag and starts.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out, errb lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- MainContext(ctx, []string{"run", "--state", stateDir, "--socket", sockPath(t), "--dial", addr}, strings.NewReader(""), &out, &errb)
	}()
	testutil.Eventually(t, within, "an attempt to reach red", func() bool {
		select {
		case code := <-done:
			t.Fatalf("run exited with %d: %s", code, errb.String())
		default:
		}
		return strings.Contains(errb.String(), "red not reached")
	})
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run exit %d: %s", code, errb.String())
		}
	case <-time.After(within):
		t.Fatal("run did not stop")
	}

	// Proves SPEC §6 ("The consumer's certificate"): `run` does not start when the second authority's roots file cannot be read.
	moved := filepath.Join(t.TempDir(), "roots.pem")
	data, err := os.ReadFile(pebbleRoots(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(moved, data, 0o600); err != nil {
		t.Fatal(err)
	}
	other, _ := initAt(t, a)
	if r := runMain(t, "wildcard-authority", "--authority", b.DirectoryURL, "--authority-roots", moved, "--caa-identity", "ca2.example.test", "--agree-tos", "--state", other); r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	if err := os.Remove(moved); err != nil {
		t.Fatal(err)
	}
	rr := runMain(t, "run", "--state", other, "--socket", sockPath(t))
	if rr.code != 1 || !strings.Contains(rr.stderr, "roots file") {
		t.Fatalf("run: exit %d: %s", rr.code, rr.stderr)
	}
}

// Proves SPEC §6 ("The consumer's certificate"): wildcard-authority refuses, with a fixed line and nothing made: without --agree-tos (after printing the terms), --staging, the first authority again, another authority once one is opened, and a machine never set up.
func TestWildcardAuthorityRefusals(t *testing.T) {
	a, b, c := startPebble(t), startPebble(t), startPebble(t)
	stateDir, _ := initAt(t, a)
	wildFiles := []string{"wildcard-account.json", "keys/wildcard-account.pem"}
	none := func(what string) {
		t.Helper()
		for _, f := range wildFiles {
			if _, err := os.Lstat(filepath.Join(stateDir, f)); !os.IsNotExist(err) {
				t.Fatalf("%s: %s was made", what, f)
			}
		}
	}
	roots := pebbleRoots(t)

	r := runMain(t, "wildcard-authority", "--authority", b.DirectoryURL, "--authority-roots", roots, "--state", stateDir)
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "subscriber agreement") || !strings.Contains(r.stderr, wildcardTermsLine) {
		t.Fatalf("no consent: exit %d, %q", r.code, r.stderr)
	}
	none("no consent")

	r = runMain(t, "wildcard-authority", "--staging", "--agree-tos", "--state", stateDir)
	if r.code != 1 || !strings.Contains(r.stderr, "production certificate") {
		t.Fatalf("staging: exit %d, %q", r.code, r.stderr)
	}
	none("staging")

	r = runMain(t, "wildcard-authority", "--authority", a.DirectoryURL, "--authority-roots", roots, "--agree-tos", "--state", stateDir)
	if r.code != 1 || !strings.Contains(r.stderr, "second account at the same authority is refused") {
		t.Fatalf("same authority: exit %d, %q", r.code, r.stderr)
	}
	none("same authority")

	if r = runMain(t, "wildcard-authority", "--authority", b.DirectoryURL, "--authority-roots", roots, "--caa-identity", "ca2.example.test", "--agree-tos", "--state", stateDir); r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}
	before, _ := os.ReadFile(filepath.Join(stateDir, "wildcard-account.json"))
	r = runMain(t, "wildcard-authority", "--authority", c.DirectoryURL, "--authority-roots", roots, "--caa-identity", "ca2.example.test", "--agree-tos", "--state", stateDir)
	if r.code != 1 || !strings.Contains(r.stderr, "already holds a second account") {
		t.Fatalf("other authority: exit %d, %q", r.code, r.stderr)
	}
	if after, _ := os.ReadFile(filepath.Join(stateDir, "wildcard-account.json")); string(after) != string(before) {
		t.Fatal("the record changed")
	}

	missing := filepath.Join(t.TempDir(), "state")
	r = runMain(t, "wildcard-authority", "--authority", b.DirectoryURL, "--agree-tos", "--state", missing)
	if r.code != 1 || !strings.Contains(r.stderr, "run init") || strings.Contains(r.stderr, missing) {
		t.Fatalf("never set up: exit %d, %q", r.code, r.stderr)
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("the state directory was made")
	}
}

// Proves SPEC §9 and AGENTS.md rule 2: wildcard-authority with neither or both of --production and --authority, or an argument, is answered with the usage and repeats nothing.
func TestWildcardAuthorityUsage(t *testing.T) {
	for _, args := range [][]string{
		{"wildcard-authority", "--agree-tos"},
		{"wildcard-authority", "--production", "--authority", "https://SECRET.example.test/dir", "--agree-tos"},
		{"wildcard-authority", "--production", "SECRET-arg"},
		{"wildcard-authority", "--SECRET-flag"},
	} {
		r := runMain(t, args...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, "SECRET") || !strings.HasPrefix(r.stderr, "usage: ") {
			t.Errorf("%q: exit %d, stderr %q", args, r.code, r.stderr)
		}
	}
}
