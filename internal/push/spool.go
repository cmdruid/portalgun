package push

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

// The spool is a directory with two sub-directories shared by two accounts
// that belong to one group: the locked account writes to "in" and reads
// "out"; the red service reads "in" and writes "out". A file waiting is
// "in/<id>.push" or "in/<id>.status" by its kind, its answer "out/<id>", where
// id is 32 lower-case hex digits. A status request's file is empty.
// Directories are made with mode 0770 and files with 0660. (This is not a
// state directory: internal/state would refuse it.)
const (
	inDir   = "in"
	outDir  = "out"
	tmpSfx  = ".tmp"
	idBytes = 16
	dirMode = 0o770
	fMode   = 0o660
)

// The errors of the spool.
var (
	// ErrFileSize: the file is larger than grant.MaxPushed (a push request:
	// than that and its first line together). Submit returns it
	// before writing anything; Next returns it, with the file's id, for a
	// file in the spool, which it does not read.
	ErrFileSize = errors.New("push: file larger than the limit")
	// ErrNoAnswer: no answer came in time.
	ErrNoAnswer = errors.New("push: no answer in time")
	// ErrBadAnswer: the answer's file is not a regular file, or is longer
	// than MaxAnswer.
	ErrBadAnswer = errors.New("push: the answer is not usable")
	// ErrSpool: the spool cannot be used.
	ErrSpool = errors.New("push: the spool cannot be used")
	// ErrID: an identifier that is not 32 lower-case hex digits.
	ErrID = errors.New("push: not an identifier")
	// ErrBusy: another request is being handled (Receive), or the spool
	// already holds as many requests as it takes (Submit).
	ErrBusy = errors.New("push: red is busy with other requests")
)

// The bounds of the spool, which the push credential alone could otherwise
// fill: Submit adds no request while "in" holds more than maxWaiting
// entries, and Next reads at most nextBatch entries of "in" at each look.
// lockFile is the file in the spool that Receive locks, so that one request
// is handled at a time.
const (
	maxWaiting = 8
	nextBatch  = 64
	lockFile   = "lock"
)

// Options are the sender's timers. They are taken from the caller so that a
// test can set them in milliseconds.
type Options struct {
	// Poll is how often Submit looks for the answer. Default 100 ms.
	Poll time.Duration
	// Wait is how long Submit waits for it. Default 30 s.
	Wait time.Duration
}

func (o Options) withDefaults() Options {
	if o.Poll <= 0 {
		o.Poll = 100 * time.Millisecond
	}
	if o.Wait <= 0 {
		o.Wait = 30 * time.Second
	}
	return o
}

// Kind is the kind of a request in the spool.
type Kind int

// The kinds of request. A push carries a push request (PushRequest): what
// it replaces on a first line, then a file of at most grant.MaxPushed
// bytes and is answered with an Answer; a status request carries nothing and
// is answered with a status document.
const (
	KindPush Kind = iota + 1
	KindStatus
)

func (k Kind) ext() string {
	switch k {
	case KindPush:
		return ".push"
	case KindStatus:
		return ".status"
	}
	return ""
}

// maxAnswer is the longest answer to a request of kind k.
func (k Kind) maxAnswer() int64 {
	if k == KindStatus {
		return MaxStatus
	}
	return MaxAnswer
}

// maxFile is the longest file a request of kind k carries: for a push, the
// line that says what it replaces and the pushed file.
func (k Kind) maxFile() int64 {
	if k == KindStatus {
		return 0
	}
	return maxExpectLine + grant.MaxPushed
}

// What a push replaces (SPEC §10, "a push says what it replaces") travels
// to the service as the first line of the push request's file in the spool:
// the expectation, as ValidExpect accepts it, and one line feed; the pushed
// file follows, byte for byte. A line in the one file, rather than a second
// file or a part of the file's name, keeps every property the spool has: the
// request is still one regular file, opened without following a link,
// written as ".tmp" and renamed, under a name of the same strict form and
// read under one size limit; there is no second file that could be missing,
// swapped or raced, and the name stays free of anything the sender chose.
// The service reads the line strictly (SplitPushRequest) before it looks at
// the file: the line is at most maxExpectLine bytes, has nothing ValidExpect
// refuses, and ends in exactly one line feed.
const maxExpectLine = 43 + 1

// ErrRequest: a push request in the spool whose first line is not what a
// push may name, or whose file is larger than grant.MaxPushed.
var ErrRequest = errors.New("push: the request is not in its form")

// PushRequest returns the bytes of a push request: expect (ValidExpect) on a
// line of its own, then file (at most grant.MaxPushed bytes). It returns
// ErrRequest for an expectation ValidExpect refuses and ErrFileSize for a
// file that is too large.
func PushRequest(expect string, file []byte) ([]byte, error) {
	if !ValidExpect(expect) {
		return nil, ErrRequest
	}
	if len(file) > grant.MaxPushed {
		return nil, ErrFileSize
	}
	out := make([]byte, 0, len(expect)+1+len(file))
	out = append(out, expect...)
	out = append(out, '\n')
	return append(out, file...), nil
}

// SplitPushRequest reads a push request as Next returned it, which another
// account wrote: the expectation on the first line and the pushed file after
// it. The first line feed must come within maxExpectLine bytes, the line
// before it must pass ValidExpect, and the file must be at most
// grant.MaxPushed bytes; otherwise it returns ErrRequest. It is a pure
// function, never panics, and its errors hold no part of data.
func SplitPushRequest(data []byte) (expect string, file []byte, err error) {
	end := -1
	for i := 0; i < len(data) && i < maxExpectLine; i++ {
		if data[i] == '\n' {
			end = i
			break
		}
	}
	if end < 0 || !ValidExpect(string(data[:end])) || len(data)-end-1 > grant.MaxPushed {
		return "", nil, ErrRequest
	}
	return string(data[:end]), data[end+1:], nil
}

// splitName reads the name of an entry of "in" that is not a temporary file:
// 32 lower-case hex digits and the extension of a kind.
func splitName(name string) (id string, k Kind, ok bool) {
	if len(name) < 2*idBytes {
		return "", 0, false
	}
	id = name[:2*idBytes]
	for _, k := range []Kind{KindPush, KindStatus} {
		if name[2*idBytes:] == k.ext() && validID(id) {
			return id, k, true
		}
	}
	return "", 0, false
}

func validID(s string) bool {
	if len(s) != 2*idBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// EnsureSpool makes the spool and its two directories, "in" and "out", with
// mode 0770 (whatever the umask), if they are missing. Submit and the red
// service both call it.
func EnsureSpool(spool string) error {
	if err := os.MkdirAll(spool, dirMode); err != nil {
		return ErrSpool
	}
	for _, d := range []string{inDir, outDir} {
		p := filepath.Join(spool, d)
		err := os.Mkdir(p, dirMode)
		if err == nil {
			// The umask may have taken bits the other account needs.
			if os.Chmod(p, dirMode) != nil {
				return ErrSpool
			}
			continue
		}
		if !errors.Is(err, fs.ErrExist) {
			return ErrSpool
		}
	}
	return nil
}

// writeFile creates dir/name.tmp exclusively, writes data, and renames it to
// dir/name.
func writeFile(dir, name string, data []byte) error {
	tmp := filepath.Join(dir, name+tmpSfx)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, fMode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(fMode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, name))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// readRegular opens path without following a symbolic link and without
// blocking, requires a regular file, and reads at most limit bytes of it. It
// returns the size the file had, and whether it was longer than limit (in
// which case data is nil).
func readRegular(path string, limit int64) (data []byte, tooLarge bool, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !st.Mode().IsRegular() {
		return nil, false, errNotRegular
	}
	if st.Size() > limit {
		return nil, true, nil
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(b)) > limit {
		return nil, true, nil
	}
	return b, false, nil
}

var errNotRegular = errors.New("push: not a regular file")

// Submit hands a request of the given kind to the service through the spool
// and returns the answer
// it writes, exactly as the service wrote it (not yet checked: see
// ParseAnswer and ParseStatus). It refuses a push request over its limit
// (its first line and grant.MaxPushed), or a
// non-empty file for a status request, or an unknown kind, with ErrFileSize
// before writing anything. It makes the spool's directories if they are
// missing, writes "in/<id>.<kind>.tmp" and renames it to "in/<id>.<kind>" for a random id
// of 32 lower-case hex digits (but first, if "in" already holds more than
// eight entries, it writes nothing and returns ErrBusy), then looks for
// "out/<id>" every opts.Poll until
// opts.Wait has passed. With no answer by then it removes "in/<id>" if still
// there and returns ErrNoAnswer; if ctx ends first it does the same and
// returns ctx's error. The answer is read with a limit of MaxAnswer for a
// push and MaxStatus for status (ErrBadAnswer beyond it, or if it is not a
// regular file) and "out/<id>" is
// removed. Errors hold no part of the file or the answer.
func Submit(ctx context.Context, spool string, kind Kind, file []byte, opts Options) ([]byte, error) {
	opts = opts.withDefaults()
	if kind.ext() == "" || int64(len(file)) > kind.maxFile() {
		return nil, ErrFileSize
	}
	if err := EnsureSpool(spool); err != nil {
		return nil, err
	}
	if full, err := inFull(spool); err != nil {
		return nil, err
	} else if full {
		return nil, ErrBusy
	}
	var raw [idBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, ErrSpool
	}
	id := hex.EncodeToString(raw[:])
	in := filepath.Join(spool, inDir, id+kind.ext())
	out := filepath.Join(spool, outDir, id)
	if err := writeFile(filepath.Join(spool, inDir), id+kind.ext(), file); err != nil {
		return nil, ErrSpool
	}
	giveUp := func() { _ = os.Remove(in) }

	deadline := time.NewTimer(opts.Wait)
	defer deadline.Stop()
	tick := time.NewTimer(opts.Poll)
	defer tick.Stop()
	last := false
	for {
		data, found, err := takeAnswer(out, kind.maxAnswer())
		if err != nil {
			giveUp()
			return nil, err
		}
		if found {
			return data, nil
		}
		if last {
			giveUp()
			return nil, ErrNoAnswer
		}
		select {
		case <-ctx.Done():
			giveUp()
			return nil, ctx.Err()
		case <-deadline.C:
			last = true // one more look, then give up
		case <-tick.C:
			tick.Reset(opts.Poll)
		}
	}
}

// inFull reports whether the spool's "in" holds more than maxWaiting
// entries, reading no more of it than that.
func inFull(spool string) (bool, error) {
	d, err := os.Open(filepath.Join(spool, inDir))
	if err != nil {
		return false, ErrSpool
	}
	defer d.Close()
	entries, err := d.ReadDir(maxWaiting + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, ErrSpool
	}
	return len(entries) > maxWaiting, nil
}

// lockSpool takes the spool's lock, without waiting, for one request. It
// returns ErrBusy if another request holds it. The lock is the file's own,
// and ends when the file returned is closed, or the process ends. The file
// is opened without following a link and without blocking, and must be a
// regular file.
func lockSpool(spool string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(spool, lockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, fMode)
	if err != nil {
		return nil, ErrSpool
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, ErrSpool
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, ErrSpool
	}
	return f, nil
}

// takeAnswer reads and removes out, if it is there.
func takeAnswer(out string, limit int64) ([]byte, bool, error) {
	if _, err := os.Lstat(out); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, ErrSpool
	}
	data, tooLarge, err := readRegular(out, limit)
	_ = os.Remove(out)
	if err != nil || tooLarge {
		return nil, false, ErrBadAnswer
	}
	return data, true, nil
}

// Next returns the oldest request waiting in the spool's "in" directory, as
// the service sees it, with its kind. ok is false if none waits. It leaves
// names ending ".tmp" alone (a sender is still writing them) and removes any
// other entry whose name is not exactly 32 lower-case hex digits followed by
// ".push" or ".status", as well as an entry with such a name that is not a
// regular file (a symbolic link, a FIFO, a directory) or cannot be opened:
// files are opened without following a link and without blocking. It reads
// at most 64 entries of "in" at each look, in the directory's own order, so
// a full directory costs it no more than that; what it does not read waits
// for a later look. A push
// request larger than its limit (its first line and grant.MaxPushed) is not
// read: Next returns its id, no data,
// ok true and ErrFileSize, and the service answers "size" with Reply. A
// status request's file must be empty: one that is not is removed and
// answered by nothing. The request stays in "in" until Reply is called for
// its id and kind. Oldest is by modification time, then by name. Errors hold
// no input.
func Next(spool string) (id string, kind Kind, file []byte, ok bool, err error) {
	dir := filepath.Join(spool, inDir)
	d, err := os.Open(dir)
	if err != nil {
		return "", 0, nil, false, ErrSpool
	}
	entries, err := d.ReadDir(nextBatch)
	_ = d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return "", 0, nil, false, ErrSpool
	}
	type item struct {
		name string
		id   string
		kind Kind
		mod  time.Time
	}
	var waiting []item
	for _, e := range entries {
		name := e.Name()
		if len(name) > len(tmpSfx) && name[len(name)-len(tmpSfx):] == tmpSfx {
			continue
		}
		wid, wk, good := splitName(name)
		if !good {
			_ = os.RemoveAll(filepath.Join(dir, name))
			continue
		}
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		waiting = append(waiting, item{name, wid, wk, info.ModTime()})
	}
	sort.Slice(waiting, func(i, j int) bool {
		if !waiting[i].mod.Equal(waiting[j].mod) {
			return waiting[i].mod.Before(waiting[j].mod)
		}
		return waiting[i].name < waiting[j].name
	})
	for _, w := range waiting {
		path := filepath.Join(dir, w.name)
		data, tooLarge, rerr := readRegular(path, w.kind.maxFile())
		switch {
		case rerr != nil:
			if !errors.Is(rerr, fs.ErrNotExist) {
				_ = os.RemoveAll(path)
			}
		case tooLarge && w.kind == KindPush:
			return w.id, w.kind, nil, true, ErrFileSize
		case tooLarge:
			_ = os.RemoveAll(path)
		default:
			return w.id, w.kind, data, true, nil
		}
	}
	return "", 0, nil, false, nil
}

// Reply gives the service's answer for the request Next returned under id and
// kind: it writes "out/<id>.tmp" and renames it to "out/<id>", and removes
// "in/<id>.<kind>" whether or not the writing worked. The answer must be at
// most MaxAnswer bytes for a push and MaxStatus for status, and id 32
// lower-case hex digits (ErrID; an unknown kind is ErrID too). A stale
// "out/<id>.tmp" is removed first, since the other account can write in "out".
func Reply(spool, id string, kind Kind, answer []byte) error {
	if !validID(id) || kind.ext() == "" {
		return ErrID
	}
	defer func() { _ = os.Remove(filepath.Join(spool, inDir, id+kind.ext())) }()
	if int64(len(answer)) > kind.maxAnswer() {
		return ErrSize
	}
	dir := filepath.Join(spool, outDir)
	_ = os.Remove(filepath.Join(dir, id+tmpSfx))
	if err := writeFile(dir, id, answer); err != nil {
		return ErrSpool
	}
	return nil
}

// Sweep removes what nobody collected: every entry of "out", and every entry
// ending ".tmp" in "in", whose modification time is before cutoff. The caller
// takes the time from its clock. A file waiting in "in" under a proper name
// is never touched. It returns ErrSpool if a directory cannot be read.
func Sweep(spool string, cutoff time.Time) error {
	var failed bool
	for _, d := range []string{outDir, inDir} {
		dir := filepath.Join(spool, d)
		entries, err := os.ReadDir(dir)
		if err != nil {
			failed = true
			continue
		}
		for _, e := range entries {
			name := e.Name()
			isTmp := len(name) > len(tmpSfx) && name[len(name)-len(tmpSfx):] == tmpSfx
			if d == inDir && !isTmp {
				continue
			}
			info, err := e.Info()
			if err != nil || !info.ModTime().Before(cutoff) {
				continue
			}
			_ = os.RemoveAll(filepath.Join(dir, name))
		}
	}
	if failed {
		return ErrSpool
	}
	return nil
}
