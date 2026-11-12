package push

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// holdLock takes the lock Receive takes, as a request being handled does,
// until the test ends.
func holdLock(t *testing.T, spool string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(spool, lockFile), os.O_RDWR|os.O_CREATE, 0o660)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
}

// Proves SPEC §9: the locked account handles one request at a time: a push while another request runs is answered "busy" having read nothing, and a status request exits with ErrBusy, writing nothing.
func TestReceiveOneAtATime(t *testing.T) {
	spool := mkSpool(t)
	holdLock(t, spool)
	var out bytes.Buffer
	if err := Receive(context.Background(), "push none", failReader{t}, &out, spool, fast); err != nil {
		t.Fatal(err)
	}
	a, err := ParseAnswer(out.Bytes())
	if err != nil || a.Result != Refused || a.Reason != ReasonBusy {
		t.Fatalf("answer %+v %v", a, err)
	}
	out.Reset()
	if err := Receive(context.Background(), "status", failReader{t}, &out, spool, fast); !errors.Is(err, ErrBusy) || out.Len() != 0 {
		t.Fatalf("status: %v, %d bytes", err, out.Len())
	}
	if n := names(t, filepath.Join(spool, inDir)); len(n) != 0 {
		t.Fatalf("requests left in the spool: %q", n)
	}
}

// Proves SPEC §9: a request is handled once the one before it has ended: the lock is given back.
func TestReceiveLockGivenBack(t *testing.T) {
	spool := mkSpool(t)
	startPushService(t, spool, okAnswer)
	for i := range 3 {
		file := []byte("file " + strconv.Itoa(i))
		var out bytes.Buffer
		if err := Receive(context.Background(), "push none", bytes.NewReader(file), &out, spool, fast); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(out.Bytes(), okAnswer(file, nil)) {
			t.Fatalf("answer %q", out.Bytes())
		}
	}
}

// fillIn puts n entries in the spool's "in".
func fillIn(t *testing.T, spool string, n int) {
	t.Helper()
	for i := range n {
		name := filepath.Join(spool, inDir, "stray-"+strconv.Itoa(i))
		if err := os.WriteFile(name, nil, 0o660); err != nil {
			t.Fatal(err)
		}
	}
}

// Proves SPEC §9: Submit adds no request while the spool already holds more than eight, and the locked account answers such a push "busy".
func TestSubmitRefusesFullSpool(t *testing.T) {
	spool := mkSpool(t)
	fillIn(t, spool, maxWaiting+1)
	if _, err := Submit(context.Background(), spool, KindPush, []byte("file"), fast); !errors.Is(err, ErrBusy) {
		t.Fatalf("Submit: %v", err)
	}
	if n := names(t, filepath.Join(spool, inDir)); len(n) != maxWaiting+1 {
		t.Fatalf("Submit wrote: %d entries", len(n))
	}
	var out bytes.Buffer
	file := []byte("the file")
	if err := Receive(context.Background(), "push none", bytes.NewReader(file), &out, spool, fast); err != nil {
		t.Fatal(err)
	}
	a, err := ParseAnswer(out.Bytes())
	if err != nil || a.Result != Refused || a.Reason != ReasonBusy || a.File != FileHash(file) {
		t.Fatalf("answer %+v %v", a, err)
	}
	out.Reset()
	if err := Receive(context.Background(), "status", failReader{t}, &out, spool, fast); !errors.Is(err, ErrBusy) || out.Len() != 0 {
		t.Fatalf("status: %v, %d bytes", err, out.Len())
	}
}

// Proves SPEC §9: with eight entries in the spool Submit still adds its request.
func TestSubmitTakesEighth(t *testing.T) {
	spool := mkSpool(t)
	fillIn(t, spool, maxWaiting)
	_, err := Submit(context.Background(), spool, KindPush, []byte("file"), Options{Poll: time.Millisecond, Wait: time.Millisecond})
	if !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("Submit: %v", err)
	}
}

// Proves SPEC §9: the service reads a bounded number of the spool's entries at each look, not the whole directory.
func TestNextReadsBounded(t *testing.T) {
	spool := mkSpool(t)
	const n = 3 * nextBatch
	fillIn(t, spool, n)
	if _, _, _, ok, err := Next(spool); ok || err != nil {
		t.Fatalf("Next: %v %v", ok, err)
	}
	// Each stray entry Next reads it removes: one look removed one batch.
	if left := len(names(t, filepath.Join(spool, inDir))); left != n-nextBatch {
		t.Fatalf("%d entries left, want %d", left, n-nextBatch)
	}
	for range 2 {
		_, _, _, _, _ = Next(spool)
	}
	if left := names(t, filepath.Join(spool, inDir)); len(left) != 0 {
		t.Fatalf("%d entries left", len(left))
	}
}
