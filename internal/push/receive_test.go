package push

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

// failReader fails the test if it is read.
type failReader struct{ t *testing.T }

func (r failReader) Read([]byte) (int, error) {
	r.t.Error("Receive read its input")
	return 0, io.EOF
}

// Proves SPEC §10: the locked account's command refuses everything but its
// one job, reading nothing and creating nothing in the spool.
func TestReceiveRefusesOtherCommands(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	for _, in := range []string{"", "push", "push  none", "push none ", "push NONE", "push any; id", "push " + aHash()[1:], "push " + aHash() + "A", " push", "push ", "push\n", "push; sh", "scp -t /", "sh", "push x", "status ", "status;id", "STATUS", " status", "status x"} {
		var out bytes.Buffer
		err := Receive(context.Background(), in, failReader{t}, &out, spool, fast)
		if !errors.Is(err, ErrCommand) || out.Len() != 0 {
			t.Errorf("%q: %v, %d bytes written", in, err, out.Len())
		}
	}
	if _, err := os.Stat(spool); !os.IsNotExist(err) {
		t.Errorf("the spool was touched: %v", err)
	}
}

// startPushService is startService for the requests Receive writes: answer
// is given the file after the request's first line, and a request not in
// its form is answered with nothing.
func startPushService(t *testing.T, spool string, answer func(file []byte, err error) []byte) *service {
	return startService(t, spool, func(req []byte, err error) []byte {
		_, f, serr := SplitPushRequest(req)
		if serr != nil {
			return nil
		}
		return answer(f, err)
	})
}

// Proves SPEC §10: for push the account hands the file, with what the
// push replaces, to the service and writes the service's answer, exactly as
// it wrote it.
func TestReceivePush(t *testing.T) {
	file := []byte("the file")
	for _, e := range []string{ExpectNone, ExpectAny, aHash()} {
		spool := filepath.Join(t.TempDir(), "spool")
		var seen []byte
		startService(t, spool, func(req []byte, _ error) []byte {
			seen = req
			_, f, _ := SplitPushRequest(req)
			return okAnswer(f, nil)
		})
		var out bytes.Buffer
		if err := Receive(context.Background(), "push "+e, bytes.NewReader(file), &out, spool, fast); err != nil {
			t.Fatal(err)
		}
		if string(seen) != e+"\n"+string(file) || !bytes.Equal(out.Bytes(), okAnswer(file, nil)) {
			t.Fatalf("service saw %q, answer %q", seen, out.Bytes())
		}
	}
}

// Proves SPEC §9: no answer in time, an answer that is not an answer, and an
// answer about another file are all no answer: nothing is written.
func TestReceiveNoAnswer(t *testing.T) {
	file := []byte("the file")
	other := func(f []byte, _ error) []byte { return okAnswer(append([]byte("not "), f...), nil) }
	cases := map[string]func(f []byte, _ error) []byte{
		"nobody":       nil,
		"garbage":      func([]byte, error) []byte { return []byte("not json") },
		"another file": other,
		"not spelled":  func(f []byte, _ error) []byte { return append(okAnswer(f, nil), '\n') },
		"empty":        func([]byte, error) []byte { return nil },
	}
	for what, ans := range cases {
		spool := filepath.Join(t.TempDir(), "spool")
		if ans != nil {
			startPushService(t, spool, ans)
		}
		var out bytes.Buffer
		err := Receive(context.Background(), "push none", bytes.NewReader(file), &out, spool, Options{Poll: time.Millisecond, Wait: 200 * time.Millisecond})
		if !errors.Is(err, ErrNoAnswer) || out.Len() != 0 {
			t.Errorf("%s: %v, %d bytes written", what, err, out.Len())
		}
	}
}

// Proves SPEC §9: more than 16 MB on standard input is answered "size" by
// the account itself, and no request is put in the spool: it holds nothing
// but its lock (taken before the input is read) and its empty directories.
func TestReceiveTooLarge(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	var out bytes.Buffer
	in := io.LimitReader(zeroReader{}, grant.MaxPushed*2)
	if err := Receive(context.Background(), "push none", in, &out, spool, fast); err != nil {
		t.Fatal(err)
	}
	a, err := ParseAnswer(out.Bytes())
	if err != nil || a.Result != Refused || a.Reason != ReasonSize {
		t.Fatalf("answer %v %+v", err, a)
	}
	if got := strings.Join(names(t, spool), " "); got != "in lock out" {
		t.Errorf("the spool holds %q", got)
	}
	for _, d := range []string{inDir, outDir} {
		if n := names(t, filepath.Join(spool, d)); len(n) != 0 {
			t.Errorf("%s holds %q", d, n)
		}
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
