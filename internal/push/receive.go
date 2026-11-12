package push

import (
	"context"
	"io"

	"github.com/cmdruid/portalgun/internal/grant"
)

// Receive is the locked account's whole job. original is the command SSH
// recorded (SSH_ORIGINAL_COMMAND). If ParseCommand refuses it, Receive
// returns ErrCommand having read nothing from in and written nothing to out
// or the spool. For push it reads at most grant.MaxPushed+1 bytes from in;
// if there are more than grant.MaxPushed it writes a "refused" answer with
// reason "size" itself (its File is the hash of the bytes it read) and
// returns nil. Otherwise it Submits the file to the spool and, if the answer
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
	switch cmd.Name {
	case CommandPush:
		return receivePush(ctx, in, out, spool, opts)
	case CommandStatus:
		return receiveStatus(ctx, out, spool, opts)
	}
	return ErrCommand
}

func receivePush(ctx context.Context, in io.Reader, out io.Writer, spool string, opts Options) error {
	file, err := io.ReadAll(io.LimitReader(in, grant.MaxPushed+1))
	if err != nil {
		return ErrSpool
	}
	if len(file) > grant.MaxPushed {
		a := NewRefused(file, ReasonSize)
		b, err := a.Marshal()
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	}
	answer, err := Submit(ctx, spool, KindPush, file, opts)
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
