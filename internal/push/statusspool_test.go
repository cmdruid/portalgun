package push

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// statusDoc is a valid status document for the service of a test to give.
func statusDoc(t testing.TB) []byte {
	t.Helper()
	b, err := goodStatus(t).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// kindService answers a status request with doc and a push with okAnswer, and
// records the kinds and files it saw.
func kindService(t *testing.T, spool string, doc []byte, seen *[]Kind, files *[][]byte) {
	t.Helper()
	startKindService(t, spool, func(kind Kind, file []byte, err error) []byte {
		*seen = append(*seen, kind)
		*files = append(*files, file)
		if kind == KindStatus {
			return doc
		}
		return okAnswer(file, err)
	})
}

// Proves SPEC §9: a request carries its kind in its file name, and a status
// request's file is empty; both kinds are answered through "out/<id>".
func TestSubmitBothKinds(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	doc := statusDoc(t)
	var kinds []Kind
	var files [][]byte
	kindService(t, spool, doc, &kinds, &files)

	got, err := Submit(context.Background(), spool, KindStatus, nil, fast)
	if err != nil || !bytes.Equal(got, doc) {
		t.Fatalf("status: %v", err)
	}
	file := []byte("the file")
	got, err = Submit(context.Background(), spool, KindPush, file, fast)
	if err != nil || !bytes.Equal(got, okAnswer(file, nil)) {
		t.Fatalf("push: %v", err)
	}
	if len(kinds) != 2 || kinds[0] != KindStatus || kinds[1] != KindPush || len(files[0]) != 0 || !bytes.Equal(files[1], file) {
		t.Errorf("the service saw %v and %q", kinds, files)
	}
	testutil.Eventually(t, within, "spool empty", func() bool {
		return len(names(t, filepath.Join(spool, "in"))) == 0 && len(names(t, filepath.Join(spool, "out"))) == 0
	})
}

// Proves SPEC §9: the sender writes a status request as "<id>.status", empty,
// with mode 0660, under a temporary name first.
func TestSubmitWritesStatusRequest(t *testing.T) {
	spool := mkSpool(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := Submit(ctx, spool, KindStatus, nil, fast); done <- err }()
	var name string
	testutil.Eventually(t, within, "request in spool", func() bool {
		n := names(t, filepath.Join(spool, "in"))
		if len(n) == 1 {
			if _, k, ok := splitName(n[0]); ok && k == KindStatus {
				name = n[0]
				return true
			}
		}
		return false
	})
	st, err := os.Stat(filepath.Join(spool, "in", name))
	if err != nil || st.Mode().Perm() != 0o660 || st.Size() != 0 || !strings.HasSuffix(name, ".status") {
		t.Errorf("%q: %v %v", name, st, err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Submit after cancel: %v", err)
	}
	if n := names(t, filepath.Join(spool, "in")); len(n) != 0 {
		t.Errorf("request left after cancel: %v", n)
	}
}

// Proves SPEC §9: a status request carries nothing: a file with it, or a kind
// nobody knows, is refused before anything is written.
func TestSubmitStatusWithFile(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	for _, c := range []struct {
		kind Kind
		file []byte
	}{{KindStatus, []byte("x")}, {Kind(0), nil}, {Kind(9), nil}} {
		if _, err := Submit(context.Background(), spool, c.kind, c.file, fast); !errors.Is(err, ErrFileSize) {
			t.Errorf("kind %d: %v", c.kind, err)
		}
	}
	if _, err := os.Stat(spool); !os.IsNotExist(err) {
		t.Errorf("the spool was touched: %v", err)
	}
}

// Proves SPEC §10: an answer to a status request is read with a limit of 16
// MB, where one to a push is read with 64 000 bytes.
func TestSubmitAnswerLimitByKind(t *testing.T) {
	for _, c := range []struct {
		kind   Kind
		size   int64
		wantOK bool
	}{
		{KindStatus, MaxAnswer + 1, true},
		{KindStatus, MaxStatus, true},
		{KindStatus, MaxStatus + 1, false},
		{KindPush, MaxAnswer, true},
		{KindPush, MaxAnswer + 1, false},
	} {
		spool := mkSpool(t)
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
				f, err := os.Create(filepath.Join(spool, "out", id+".w"))
				if err != nil {
					return
				}
				_ = f.Truncate(c.size) // sparse
				_ = f.Close()
				_ = os.Rename(filepath.Join(spool, "out", id+".w"), filepath.Join(spool, "out", id))
				return
			}
		}()
		var file []byte
		if c.kind == KindPush {
			file = []byte("x")
		}
		got, err := Submit(context.Background(), spool, c.kind, file, fast)
		cancel()
		if c.wantOK && (err != nil || int64(len(got)) != c.size) {
			t.Errorf("kind %d size %d: %v", c.kind, c.size, err)
		}
		if !c.wantOK && (!errors.Is(err, ErrBadAnswer) || got != nil) {
			t.Errorf("kind %d size %d: %v", c.kind, c.size, err)
		}
	}
}

// Proves SPEC §10: Next gives the kind of each request, takes a push and a
// status request side by side, removes a status request that is not empty
// (answering nothing), and removes names that fit neither kind.
func TestNextKinds(t *testing.T) {
	spool := mkSpool(t)
	in := filepath.Join(spool, "in")
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	write := func(name, data string, age time.Duration) {
		t.Helper()
		p := filepath.Join(in, name)
		if err := os.WriteFile(p, []byte(data), 0o660); err != nil {
			t.Fatal(err)
		}
		past := time.Now().Add(-age)
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatal(err)
		}
	}
	write(a+".status", "not empty", 3*time.Hour) // the oldest, and refused
	write(b+".status", "", 2*time.Hour)
	write(c+".push", "file", time.Hour)
	write(strings.Repeat("d", 32), "", time.Hour) // the old name, with no kind
	write(strings.Repeat("e", 32)+".statuss", "", time.Hour)

	id, kind, file, ok, err := Next(spool)
	if err != nil || !ok || id != b || kind != KindStatus || len(file) != 0 {
		t.Fatalf("first: %q %v %q %v %v", id, kind, file, ok, err)
	}
	if err := Reply(spool, id, kind, statusDoc(t)); err != nil {
		t.Fatal(err)
	}
	id, kind, file, ok, err = Next(spool)
	if err != nil || !ok || id != c || kind != KindPush || string(file) != "file" {
		t.Fatalf("second: %q %v %q %v %v", id, kind, file, ok, err)
	}
	if err := Reply(spool, id, kind, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok, err := Next(spool); ok || err != nil {
		t.Fatalf("third: %v %v", ok, err)
	}
	if n := names(t, in); len(n) != 0 {
		t.Errorf("left in the spool: %v", n)
	}
	// Only the two that were answered have an answer; the refused one has none.
	out := names(t, filepath.Join(spool, "out"))
	if len(out) != 2 {
		t.Errorf("out: %v", out)
	}
	for _, n := range out {
		if n == a {
			t.Error("the non-empty status request was answered")
		}
	}
}

// Proves SPEC §10: Reply takes up to 16 MB for a status request and 64 000
// bytes for a push, and removes the request of its own kind only.
func TestReplyByKind(t *testing.T) {
	spool := mkSpool(t)
	id := strings.Repeat("f", 32)
	big := make([]byte, MaxAnswer+1)
	if err := Reply(spool, id, KindPush, big); !errors.Is(err, ErrSize) {
		t.Errorf("push: %v", err)
	}
	if err := Reply(spool, id, KindStatus, make([]byte, MaxStatus+1)); !errors.Is(err, ErrSize) {
		t.Errorf("status: %v", err)
	}
	if err := Reply(spool, id, Kind(0), nil); !errors.Is(err, ErrID) {
		t.Errorf("kind 0: %v", err)
	}
	other := filepath.Join(spool, "in", id+".push")
	if err := os.WriteFile(other, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spool, "in", id+".status"), nil, 0o660); err != nil {
		t.Fatal(err)
	}
	if err := Reply(spool, id, KindStatus, big); err != nil {
		t.Fatal(err)
	}
	if n := names(t, filepath.Join(spool, "in")); len(n) != 1 || n[0] != id+".push" {
		t.Errorf("in: %v", n)
	}
	if b, err := os.ReadFile(filepath.Join(spool, "out", id)); err != nil || len(b) != len(big) {
		t.Errorf("answer: %d bytes %v", len(b), err)
	}
}

// Proves SPEC §9: for status the account reads nothing from standard input,
// asks the service, and writes the document exactly as the service wrote it.
func TestReceiveStatus(t *testing.T) {
	spool := filepath.Join(t.TempDir(), "spool")
	doc := statusDoc(t)
	var kinds []Kind
	var files [][]byte
	kindService(t, spool, doc, &kinds, &files)
	var out bytes.Buffer
	if err := Receive(context.Background(), "status", failReader{t}, &out, spool, fast); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), doc) || len(kinds) != 1 || kinds[0] != KindStatus || len(files[0]) != 0 {
		t.Fatalf("the service saw %v; %d bytes written", kinds, out.Len())
	}
}

// Proves SPEC §9: for status, no answer in time, and an answer that does not
// pass ParseStatus, are no answer: nothing is written.
func TestReceiveStatusNoAnswer(t *testing.T) {
	good := statusDoc(t)
	cases := map[string][]byte{
		"nobody":        nil,
		"garbage":       []byte("not json"),
		"a push answer": okAnswer([]byte("x"), nil),
		"not spelled":   append(bytes.Clone(good), '\n'),
		"empty":         {},
	}
	for what, doc := range cases {
		spool := filepath.Join(t.TempDir(), "spool")
		if what != "nobody" {
			startKindService(t, spool, func(Kind, []byte, error) []byte { return doc })
		}
		var out bytes.Buffer
		err := Receive(context.Background(), "status", failReader{t}, &out, spool, Options{Poll: time.Millisecond, Wait: 200 * time.Millisecond})
		if !errors.Is(err, ErrNoAnswer) || out.Len() != 0 {
			t.Errorf("%s: %v, %d bytes written", what, err, out.Len())
		}
	}
}
