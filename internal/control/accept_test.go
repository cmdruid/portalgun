package control

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"syscall"
	"testing"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// msgLog is a slog handler that keeps the messages logged.
type msgLog struct {
	mu   sync.Mutex
	msgs []string
}

func (l *msgLog) Enabled(context.Context, slog.Level) bool { return true }
func (l *msgLog) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *msgLog) WithGroup(string) slog.Handler            { return l }
func (l *msgLog) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	l.msgs = append(l.msgs, r.Message)
	l.mu.Unlock()
	return nil
}

func (l *msgLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.msgs)
}

// exhaustDescriptors lowers the process's limit on open files and opens
// files until it is reached, leaving one free. It returns a function that
// closes them and puts the limit back.
func exhaustDescriptors(t *testing.T) func() {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	low := old
	low.Cur = uint64(len(entries)) + 64
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	var files []*os.File
	restore := func() {
		for _, f := range files {
			f.Close()
		}
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
			t.Fatal(err)
		}
	}
	for {
		f, err := os.Open(os.DevNull)
		if err != nil {
			if !errors.Is(err, syscall.EMFILE) {
				restore()
				t.Fatalf("open: %v", err)
			}
			break
		}
		files = append(files, f)
	}
	if len(files) == 0 {
		restore()
		t.Fatal("no descriptor could be opened")
	}
	// One free, for the caller's end of the connection.
	files[len(files)-1].Close()
	files = files[:len(files)-1]
	return restore
}

// Proves SPEC §10: a shortage of file descriptors does not stop the control
// socket: the accept that failed is tried again, and once descriptors are
// free a caller is answered.
func TestAcceptSurvivesDescriptorShortage(t *testing.T) {
	lg := &msgLog{}
	s := listen(t, Config{Log: slog.New(lg)})
	restore := exhaustDescriptors(t)
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: s.Path(), Net: "unix"})
	if err != nil {
		restore()
		t.Fatalf("dial with one descriptor free: %v", err)
	}
	// The server's accept finds no descriptor for its end.
	testutil.Eventually(t, within, "the failed accept logged", func() bool { return lg.count() > 0 })
	c.Close()
	restore()
	out := call(t, s.Path(), NamesRequest())
	if _, err := ParseNames(out); err != nil {
		t.Fatalf("answer after the shortage: %v", err)
	}
}
