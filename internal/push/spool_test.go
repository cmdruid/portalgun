package push

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/testutil"
)

const within = 10 * time.Second

var fast = Options{Poll: 2 * time.Millisecond, Wait: within}

// aHash() is a statement's hash as grant.Hash writes it.
func aHash() string { return grant.Hash([]byte("a statement")) }

// Proves SPEC §10: the locked account's command accepts exactly the word
// status, or push, one space, and what the push replaces (a statement's
// hash, none or any), with nothing around it.
func TestParseCommand(t *testing.T) {
	for _, c := range []struct{ in, name, expect string }{
		{"status", CommandStatus, ""},
		{"push none", CommandPush, ExpectNone},
		{"push any", CommandPush, ExpectAny},
		{"push " + aHash(), CommandPush, aHash()},
	} {
		got, err := ParseCommand(c.in)
		if err != nil || got != (Command{Name: c.name, Expect: c.expect}) {
			t.Fatalf("%q: %v %+v", c.in, err, got)
		}
	}
	for _, in := range []string{
		// Proves SPEC §10: the bare word push, which names nothing it replaces, is refused.
		"push",
		// Proves SPEC §10: push and what it replaces are separated by exactly one space.
		"push  none", "push\tnone", "pushnone", " push none", "push none ", "push none\n", "push\nnone",
		// Proves SPEC §10: the words none and any have one spelling.
		"push NONE", "push None", "push ANY", "push nothing", "push all", "push -", "push \"none\"",
		// Proves SPEC §10: what a push replaces is one thing: no second word, no shell.
		"push any; id", "push none none", "push any && id", "push none\x00", "push " + aHash() + " any", "push $(id)",
		// Proves SPEC §10: a statement's hash is exactly 43 characters of base64url in their one spelling.
		"push " + aHash()[1:], "push " + aHash() + "A", "push " + aHash() + "=", "push " + strings.ToUpper(aHash()[:1]) + aHash()[1:42] + "+",
		"push " + aHash()[:42] + "/", "push " + strings.Repeat("A", 42) + "B", "push " + strings.Repeat("A", 43) + "\n",
		"", " ", "push ", " push", "push\n", "push\r\n", "\npush", "push\x00", "push;sh", "push; sh",
		"push x", "push --reset-clock", "Push", "PUSH", "push\tx", "pus", "pushh", "status ", " status", "status\n", "status;id", "status;", "STATUS", "Status", "status x",
		"status\x00", "statu", "statuss", "push status", "status push", "status -v", "push\tstatus",
		"sh", "scp -t /", "scp -t /tmp",
		"sftp", "/usr/bin/portal-red receive", "push ", "ｐush", "push && id", "$(push)", "'push'", "rsync --server .",
	} {
		c, err := ParseCommand(in)
		if !errors.Is(err, ErrCommand) || c != (Command{}) {
			t.Errorf("%q: %v %+v", in, err, c)
		}
		if err != nil && strings.Contains(err.Error(), "scp") {
			t.Errorf("error repeats the input: %v", err)
		}
	}
}

// isHash reports, apart from the code under test, whether s is a SHA-256
// hash in base64url's one spelling with no padding.
func isHash(s string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}

// Proves SPEC §10: nothing but status, push none, push any and push with a
// statement's hash is ever accepted, and nothing panics.
func FuzzParseCommand(f *testing.F) {
	for _, s := range []string{"push", "status", "", "push ", "status ", "status;id", "STATUS", "sh", "push\n", "scp -t /",
		"push none", "push any", "push " + aHash(), "push  none", "push none ", "push any; id", "push " + aHash()[1:], "push " + aHash() + "A"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		c, err := ParseCommand(in)
		if err == nil {
			switch {
			case in == "status" && c == (Command{Name: CommandStatus}):
			case (in == "push none" || in == "push any") && c == (Command{Name: CommandPush, Expect: in[5:]}):
			case strings.HasPrefix(in, "push ") && isHash(in[5:]) && c == (Command{Name: CommandPush, Expect: in[5:]}):
			default:
				t.Fatal("accepted something other than status or push with what it replaces")
			}
			return
		}
		if !errors.Is(err, ErrCommand) || c != (Command{}) {
			t.Fatal("a refusal that is not ErrCommand, or that returns a command")
		}
	})
}

func TestReplaces(t *testing.T) {
	other := grant.Hash([]byte("another statement"))
	for _, c := range []struct {
		expect, held string
		want         bool
	}{
		// Proves SPEC §10: a push that names the statement red holds may replace it.
		{aHash(), aHash(), true},
		// Proves SPEC §10: a push that names another statement than the one red holds is refused.
		{aHash(), other, false},
		// Proves SPEC §10: a push that names a statement while red holds none is refused.
		{aHash(), "", false},
		// Proves SPEC §10: a push that names none while red holds a statement is refused.
		{ExpectNone, aHash(), false},
		// Proves SPEC §10: a push that names none may replace nothing.
		{ExpectNone, "", true},
		// Proves SPEC §10: a push that names any is not compared with what red holds.
		{ExpectAny, aHash(), true},
		// Proves SPEC §10: a push that names any is not compared with what red holds.
		{ExpectAny, "", true},
		// Proves SPEC §10: what a push may name has one spelling; anything else replaces nothing.
		{"", "", false},
		// Proves SPEC §10: what a push may name has one spelling; anything else replaces nothing.
		{"NONE", "", false},
		// Proves SPEC §10: what a push may name has one spelling; anything else replaces nothing.
		{aHash() + "=", aHash() + "=", false},
	} {
		if got := Replaces(c.expect, c.held); got != c.want {
			t.Errorf("Replaces(%q, %q) = %v", c.expect, c.held, got)
		}
	}
}

// Proves SPEC §10: what a push replaces travels to the service on the
// request's first line, and the service reads it strictly: one of the three
// forms, one line feed, then the file under its own limit.
func TestPushRequest(t *testing.T) {
	file := []byte("the file\nwith a line\n")
	for _, e := range []string{ExpectNone, ExpectAny, aHash()} {
		req, err := PushRequest(e, file)
		if err != nil {
			t.Fatal(err)
		}
		if string(req) != e+"\n"+string(file) {
			t.Fatalf("request %q", req)
		}
		got, f, err := SplitPushRequest(req)
		if err != nil || got != e || !bytes.Equal(f, file) {
			t.Fatalf("%s: %v %q %q", e, err, got, f)
		}
	}
	if _, f, err := SplitPushRequest([]byte("none\n")); err != nil || len(f) != 0 {
		t.Errorf("an empty file: %v", err)
	}
	if _, err := PushRequest("push", file); !errors.Is(err, ErrRequest) {
		t.Errorf("a bad expectation: %v", err)
	}
	if _, err := PushRequest(ExpectAny, make([]byte, grant.MaxPushed+1)); !errors.Is(err, ErrFileSize) {
		t.Errorf("a file too large: %v", err)
	}
	big := append([]byte("any\n"), make([]byte, grant.MaxPushed)...)
	if _, _, err := SplitPushRequest(big); err != nil {
		t.Errorf("a file at the limit: %v", err)
	}
	for _, bad := range []string{
		"", "none", "\nfile", "NONE\nfile", "none \nfile", " none\nfile", "none\r\nfile", "push none\nfile",
		aHash()[1:] + "\nfile", aHash() + "A\nfile", strings.Repeat("A", 100) + "\nfile", "nonefile",
		"SECRET-TEXT\n",
	} {
		_, _, err := SplitPushRequest([]byte(bad))
		if !errors.Is(err, ErrRequest) || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, _, err := SplitPushRequest(append(big, 'x')); !errors.Is(err, ErrRequest) {
		t.Errorf("a file over the limit: %v", err)
	}
}

// Proves SPEC §10: the service reads nothing but a request in its form from
// the spool, and nothing panics.
func FuzzSplitPushRequest(f *testing.F) {
	for _, s := range []string{"none\n", "any\nfile", aHash() + "\n{}", "", "\n", "none", "NONE\n", aHash() + "A\n", "none\r\n"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		e, file, err := SplitPushRequest(in)
		if err != nil {
			if !errors.Is(err, ErrRequest) || e != "" || file != nil {
				t.Fatal("a refusal that returns something")
			}
			return
		}
		if e != ExpectNone && e != ExpectAny && !isHash(e) {
			t.Fatal("accepted an expectation not in its form")
		}
		if !bytes.Equal(in, append([]byte(e+"\n"), file...)) {
			t.Fatal("the request is not its expectation, a line feed and its file")
		}
	})
}

// service runs a loop like red's: it answers every file with the answer
// made from it, until stopped.
type service struct {
	wg   sync.WaitGroup
	stop context.CancelFunc
}

func startService(t *testing.T, spool string, answer func(file []byte, err error) []byte) *service {
	return startKindService(t, spool, func(_ Kind, file []byte, err error) []byte { return answer(file, err) })
}

func startKindService(t *testing.T, spool string, answer func(kind Kind, file []byte, err error) []byte) *service {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := &service{stop: cancel}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for ctx.Err() == nil {
			id, kind, file, ok, err := Next(spool)
			if !ok {
				select {
				case <-ctx.Done():
				case <-time.After(time.Millisecond):
				}
				continue
			}
			_ = Reply(spool, id, kind, answer(kind, file, err))
		}
	}()
	t.Cleanup(func() { cancel(); s.wg.Wait() })
	return s
}

func okAnswer(file []byte, _ error) []byte {
	a := NewRefused(file, ReasonBusy, "")
	b, _ := a.Marshal()
	return b
}

func mkSpool(t *testing.T) string {
	t.Helper()
	spool := filepath.Join(t.TempDir(), "spool")
	if err := EnsureSpool(spool); err != nil {
		t.Fatal(err)
	}
	return spool
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// Proves SPEC §9: the sender puts the file in the spool and gets the
// service's answer back, exactly; the spool is left empty and has the modes
// two accounts of one group need.
func TestSubmitRoundTrip(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	startService(t, spool, okAnswer) // the spool does not exist yet: Submit makes it
	file := []byte(`{"some":"file"}`)
	got, err := Submit(context.Background(), spool, KindPush, file, fast)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, okAnswer(file, nil)) {
		t.Fatalf("answer %s", got)
	}
	testutil.Eventually(t, within, "spool empty", func() bool {
		return len(names(t, filepath.Join(spool, "in"))) == 0 && len(names(t, filepath.Join(spool, "out"))) == 0
	})
	for _, d := range []string{"in", "out"} {
		st, err := os.Stat(filepath.Join(spool, d))
		if err != nil || st.Mode().Perm() != 0o770 {
			t.Errorf("%s: %v %v", d, err, st.Mode())
		}
	}
}

// Proves SPEC §9: the file's mode is 0660 and its name 32 lower-case hex
// digits, written under a temporary name first.
func TestSubmitWritesIdentifiedFile(t *testing.T) {
	spool := mkSpool(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := Submit(ctx, spool, KindPush, []byte("x"), fast); done <- err }()
	var id string
	testutil.Eventually(t, within, "file in spool", func() bool {
		n := names(t, filepath.Join(spool, "in"))
		if len(n) == 1 {
			if i, k, ok := splitName(n[0]); ok && k == KindPush {
				id = i
				return true
			}
		}
		return false
	})
	st, err := os.Stat(filepath.Join(spool, "in", id+".push"))
	if err != nil || st.Mode().Perm() != 0o660 {
		t.Errorf("mode %v %v", st.Mode(), err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Submit after cancel: %v", err)
	}
	if n := names(t, filepath.Join(spool, "in")); len(n) != 0 {
		t.Errorf("file left after cancel: %v", n)
	}
}

// Proves SPEC §9: no answer in time is ErrNoAnswer, and the file is taken
// back out of the spool.
func TestSubmitNoAnswer(t *testing.T) {
	spool := mkSpool(t)
	_, err := Submit(context.Background(), spool, KindPush, []byte("x"), Options{Poll: time.Millisecond, Wait: 30 * time.Millisecond})
	if !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("error %v", err)
	}
	if n := names(t, filepath.Join(spool, "in")); len(n) != 0 {
		t.Errorf("file left: %v", n)
	}
}

// Proves SPEC §9: a file over 16 MB is refused before anything is written.
func TestSubmitTooLarge(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	_, err := Submit(context.Background(), spool, KindPush, make([]byte, maxExpectLine+grant.MaxPushed+1), fast)
	if !errors.Is(err, ErrFileSize) {
		t.Fatalf("error %v", err)
	}
	if _, err := os.Stat(spool); !os.IsNotExist(err) {
		t.Errorf("the spool was touched: %v", err)
	}
}

// Proves SPEC §10: an answer is read with a limit, and one that is not a
// regular file is not followed.
func TestSubmitBadAnswer(t *testing.T) {
	for _, what := range []string{"large", "symlink"} {
		spool := mkSpool(t)
		secret := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(secret, []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			for ctx.Err() == nil {
				es, _ := os.ReadDir(filepath.Join(spool, "in"))
				if len(es) == 0 {
					continue
				}
				id, _, ok := splitName(es[0].Name())
				if !ok {
					continue
				}
				out := filepath.Join(spool, "out", id)
				if what == "large" {
					// Put in place whole, as red puts an answer: a file
					// written where it stands is seen empty first, and
					// an empty answer is within the limit.
					tmp := filepath.Join(spool, "large")
					_ = os.WriteFile(tmp, make([]byte, MaxAnswer+1), 0o660)
					_ = os.Rename(tmp, out)
				} else {
					_ = os.Symlink(secret, out)
				}
				return
			}
		}()
		got, err := Submit(context.Background(), spool, KindPush, []byte("x"), fast)
		cancel()
		if !errors.Is(err, ErrBadAnswer) || got != nil {
			t.Errorf("%s: %v %q", what, err, got)
		}
		if n := names(t, filepath.Join(spool, "out")); len(n) != 0 {
			t.Errorf("%s: out not cleaned: %v", what, n)
		}
	}
}

// Proves SPEC §10: the service ignores a file still being written, removes
// what is not a name it knows, never follows a link and never blocks on a
// FIFO.
func TestNextHostileEntries(t *testing.T) {
	spool := mkSpool(t)
	in := filepath.Join(spool, "in")
	id := strings.Repeat("a", 32)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(in, id+".push.tmp"), []byte("half"), 0o660))
	for _, bad := range []string{"junk", strings.Repeat("A", 32), strings.Repeat("a", 31), strings.Repeat("a", 33), ".hidden", "x.tmpx",
		strings.Repeat("a", 32) + ".", strings.Repeat("a", 32) + ".other", strings.Repeat("a", 32) + ".PUSH", strings.Repeat("a", 32) + ".push.x"} {
		must(os.WriteFile(filepath.Join(in, bad), []byte("x"), 0o660))
	}
	must(os.Mkdir(filepath.Join(in, "dir"), 0o770))
	must(os.Symlink(secret, filepath.Join(in, strings.Repeat("b", 32)+".push")))
	must(syscall.Mkfifo(filepath.Join(in, strings.Repeat("c", 32)+".status"), 0o660))
	must(os.Mkdir(filepath.Join(in, strings.Repeat("d", 32)+".push"), 0o770))

	done := make(chan struct{})
	var ok bool
	var err error
	go func() { _, _, _, ok, err = Next(spool); close(done) }()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatal("Next blocked")
	}
	if ok || err != nil {
		t.Fatalf("Next found %v %v among nothing but hostile entries", ok, err)
	}
	if n := names(t, in); len(n) != 1 || n[0] != id+".push.tmp" {
		t.Errorf("left in the spool: %v", n)
	}

	// A real file is found, and the oldest first.
	older, newer := strings.Repeat("1", 32), strings.Repeat("0", 32)
	must(os.WriteFile(filepath.Join(in, newer+".push"), []byte("new"), 0o660))
	must(os.WriteFile(filepath.Join(in, older+".push"), []byte("old"), 0o660))
	past := time.Now().Add(-time.Hour)
	must(os.Chtimes(filepath.Join(in, older+".push"), past, past))
	gotID, kind, file, ok, err := Next(spool)
	if err != nil || !ok || gotID != older || kind != KindPush || string(file) != "old" {
		t.Fatalf("Next: %q %q %v %v", gotID, file, ok, err)
	}
	must(Reply(spool, gotID, KindPush, []byte("answer")))
	gotID, _, file, ok, _ = Next(spool)
	if !ok || gotID != newer || string(file) != "new" {
		t.Fatalf("second Next: %q %q %v", gotID, file, ok)
	}
}

// Proves SPEC §10: a file over 16 MB in the spool is reported as too large
// without being read.
func TestNextTooLarge(t *testing.T) {
	spool := mkSpool(t)
	id := strings.Repeat("e", 32)
	p := filepath.Join(spool, "in", id+".push")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxExpectLine + grant.MaxPushed + 1); err != nil { // sparse: nothing is written
		t.Fatal(err)
	}
	f.Close()
	gotID, _, file, ok, err := Next(spool)
	if gotID != id || file != nil || !ok || !errors.Is(err, ErrFileSize) {
		t.Fatalf("Next: %q %d %v %v", gotID, len(file), ok, err)
	}
	if err := Reply(spool, id, KindPush, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Errorf("the file is still in the spool: %v", err)
	}
}

// Proves SPEC §10: the service answers by writing a temporary file and
// renaming it, over anything the other account planted, and removes the
// waiting file.
func TestReply(t *testing.T) {
	spool := mkSpool(t)
	id := strings.Repeat("f", 32)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spool, "in", id+".push"), []byte("x"), 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(spool, "out", id+".tmp")); err != nil {
		t.Fatal(err)
	}
	if err := Reply(spool, id, KindPush, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(secret); err != nil || string(b) != "SECRET" {
		t.Errorf("the planted link was written through: %q %v", b, err)
	}
	b, err := os.ReadFile(filepath.Join(spool, "out", id))
	if err != nil || string(b) != "hello" {
		t.Errorf("answer %q %v", b, err)
	}
	if n := names(t, filepath.Join(spool, "in")); len(n) != 0 {
		t.Errorf("in: %v", n)
	}
	if n := names(t, filepath.Join(spool, "out")); len(n) != 1 {
		t.Errorf("out: %v", n)
	}
	if err := Reply(spool, "../x", KindPush, nil); !errors.Is(err, ErrID) {
		t.Errorf("bad id: %v", err)
	}
	if err := Reply(spool, id, KindPush, make([]byte, MaxAnswer+1)); !errors.Is(err, ErrSize) {
		t.Errorf("long answer: %v", err)
	}
}

// Proves SPEC §10: answers nobody collected, and half-written files, are
// swept once old enough; a file waiting for the service is not.
func TestSweep(t *testing.T) {
	spool := mkSpool(t)
	waiting := strings.Repeat("1", 32)
	files := map[string]string{
		"out/" + strings.Repeat("2", 32):          "old",
		"out/" + strings.Repeat("3", 32) + ".tmp": "old",
		"in/" + strings.Repeat("4", 32) + ".tmp":  "old",
		"in/" + waiting + ".push":                 "old",
		"out/" + strings.Repeat("5", 32):          "new",
	}
	past := time.Now().Add(-time.Hour)
	for name, age := range files {
		p := filepath.Join(spool, name)
		if err := os.WriteFile(p, []byte("x"), 0o660); err != nil {
			t.Fatal(err)
		}
		if age == "old" {
			if err := os.Chtimes(p, past, past); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := Sweep(spool, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := names(t, filepath.Join(spool, "in")); len(n) != 1 || n[0] != waiting+".push" {
		t.Errorf("in: %v", n)
	}
	if n := names(t, filepath.Join(spool, "out")); len(n) != 1 || n[0] != strings.Repeat("5", 32) {
		t.Errorf("out: %v", n)
	}
}
