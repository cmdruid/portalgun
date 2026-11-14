package hello

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Proves SPEC §13 (testing): the test service on a Unix socket makes a
// socket file of mode 0660, and the file goes when the listener closes.
func TestListenSocketMakesASocketOf0660(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hello.sock")
	ln, err := ListenSocket(p)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o660 {
		t.Errorf("mode %v", fi.Mode())
	}
	c, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	ln.Close()
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("the socket file stayed after close: %v", err)
	}
}

// Proves SPEC §13 (testing): a socket on which a service listens is not
// taken from it.
func TestListenSocketRefusesALiveSocket(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hello.sock")
	ln, err := ListenSocket(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if second, err := ListenSocket(p); err == nil {
		second.Close()
		t.Fatal("a second listen on a live socket was accepted")
	}
	c, err := net.Dial("unix", p)
	if err != nil {
		t.Fatalf("the first listener lost its socket: %v", err)
	}
	c.Close()
}

// Proves SPEC §13 (testing): a socket file left by a service that is gone
// is replaced.
func TestListenSocketReplacesAStaleSocket(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hello.sock")
	old, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	// Leave the file behind, as a killed service does.
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	old.Close()
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("no stale file: %v", err)
	}
	ln, err := ListenSocket(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != 0o660 {
		t.Errorf("replaced socket: %v, %v", fi, err)
	}
}

// Proves SPEC §13 (testing): something at the path that is not a socket is
// refused and left alone.
func TestListenSocketLeavesAFileAlone(t *testing.T) {
	p := filepath.Join(t.TempDir(), "hello.sock")
	if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ln, err := ListenSocket(p); err == nil {
		ln.Close()
		t.Fatal("a regular file was replaced")
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != "keep" {
		t.Errorf("file now %q, %v", b, err)
	}
}
