package push

import (
	"context"
	"errors"
	"io"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Receive is the locked account's whole job. original is the command SSH
// recorded (SSH_ORIGINAL_COMMAND). If ParseCommand refuses it, Receive
// returns ErrCommand having read nothing from in and written nothing to out
// or the spool.
//
// It handles one request at a time: before reading anything it takes the
// spool's lock without waiting. If another request holds it, Receive reads
// nothing and, for push, writes a "refused" answer with reason "busy" (its
// File the hash of no bytes) and returns nil; for status it writes nothing
// and returns ErrBusy. The same answers are given if the spool already holds
// more requests than Submit adds to (ErrBusy from Submit), but by then a
// push's file has been read, and the answer is about it.
//
// For push it reads at most grant.MaxPushed+1 bytes from in;
// if there are more than grant.MaxPushed it writes a "refused" answer with
// reason "size" itself (its File is the hash of the bytes it read) and
// returns nil. Otherwise it Submits the file, with what the command says it
// replaces on a line before it (PushRequest), to the spool and, if the answer
// that comes back is an Answer (ParseAnswer) about this very file (its File
// is the file's FileHash), writes the bytes exactly as the service wrote them
// to out and returns nil. With no answer in time it writes nothing and
// returns ErrNoAnswer; an answer that is not usable counts as no answer.
// For status it reads nothing from in, submits a status request, and writes
// the document that comes back exactly as the service wrote it, if it passes
// ParseStatus; otherwise it writes nothing and returns ErrNoAnswer. Other
// errors are Submit's. Errors hold no part of the input.
func Receive(ctx context.Context, original string, in io.Reader, out io.Writer, spool string, opts Options) error {
	cmd, err := ParseCommand(original)
	if err != nil {
		return err
	}
	if err := EnsureSpool(spool); err != nil {
		return err
	}
	lock, err := lockSpool(spool)
	if errors.Is(err, ErrBusy) && cmd.Name == CommandPush {
		return writeRefused(out, nil, ReasonBusy)
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	switch cmd.Name {
	case CommandPush:
		return receivePush(ctx, cmd.Expect, in, out, spool, opts)
	case CommandStatus:
		return receiveStatus(ctx, out, spool, opts)
	}
	return ErrCommand
}

func receivePush(ctx context.Context, expect string, in io.Reader, out io.Writer, spool string, opts Options) error {
	file, err := io.ReadAll(io.LimitReader(in, grant.MaxPushed+1))
	if err != nil {
		return ErrSpool
	}
	if len(file) > grant.MaxPushed {
		return writeRefused(out, file, ReasonSize)
	}
	req, err := PushRequest(expect, file)
	if err != nil {
		return err // not reached: ParseCommand checked expect, and the size is checked above
	}
	answer, err := Submit(ctx, spool, KindPush, req, opts)
	if errors.Is(err, ErrBusy) {
		return writeRefused(out, file, ReasonBusy)
	}
	if err != nil {
		return err
	}
	a, perr := ParseAnswer(answer)
	if perr != nil || a.File != FileHash(file) {
		return ErrNoAnswer
	}
	_, err = out.Write(answer)
	return err
}

// writeRefused writes Receive's own "refused" answer about file. The locked
// account does not know what red holds, so the answer's Held is empty.
func writeRefused(out io.Writer, file []byte, reason string) error {
	a := NewRefused(file, reason, "")
	b, err := a.Marshal()
	if err != nil {
		return err
	}
	_, err = out.Write(b)
	return err
}

func receiveStatus(ctx context.Context, out io.Writer, spool string, opts Options) error {
	doc, err := Submit(ctx, spool, KindStatus, nil, opts)
	if err != nil {
		return err
	}
	if _, perr := ParseStatus(doc); perr != nil {
		return ErrNoAnswer
	}
	_, err = out.Write(doc)
	return err
}
