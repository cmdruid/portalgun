package tunnel

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// unexpired is a context whose deadline is d but whose Err is still nil: the
// moment, under load, after the stream's own deadline timer has fired and
// before the context's timer for the same instant has. Done is nil, so only
// the deadline can end a call made with it.
type unexpired struct {
	context.Context
	d time.Time
}

func (c unexpired) Deadline() (time.Time, bool) { return c.d, true }

func unexpiredAt(d time.Time) context.Context {
	return unexpired{Context: context.Background(), d: d}
}

// Proves SPEC §10: a send that is not done by its deadline says so itself,
// whether or not its context has yet noticed the deadline passing, so that
// red can close the tunnel of a machine that does not take a grant in time and
// say why.
func TestSendDeadlineReported(t *testing.T) {
	t.Run("deadline already passed", func(t *testing.T) {
		p := newPair(t, pairOpts{cfg: fastConfig()})
		err := p.red.Send(unexpiredAt(time.Unix(1, 0)), Message{Type: TypeGrant, Envelope: []byte(`{}`)})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want an error wrapping context.DeadlineExceeded", err)
		}
		// Nothing was written, so the tunnel stays up.
		if isClosed(p.red.Done()) {
			t.Fatal("the tunnel ended")
		}
	})
	t.Run("deadline passes part way", func(t *testing.T) {
		p := newPair(t, pairOpts{cfg: fastConfig()})
		ctx, cancel := context.WithTimeout(context.Background(), within)
		defer cancel()
		// Blue takes this one off the stream and then waits, unasked, to
		// hand it over: from now on blue reads nothing on the control stream.
		if err := p.red.Send(ctx, Message{Type: TypeGrant, Envelope: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		// More than the stream's window: the write stops part way.
		big := []byte(`{"p":"` + string(bytes.Repeat([]byte("a"), 300_000)) + `"}`)
		err := p.red.Send(unexpiredAt(time.Now().Add(time.Second)), Message{Type: TypeGrant, Envelope: big})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want an error wrapping context.DeadlineExceeded", err)
		}
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("got %v, want an error wrapping ErrClosed", err)
		}
		waitDone(t, "red's Done", p.red.Done())
	})
}

// Proves SPEC §10: opening a stream that is not done by its deadline says so
// itself, whether or not its context has yet noticed the deadline passing, so
// that red can close a browser's connection to a machine that does not take
// its stream in time and say why.
func TestOpenDeadlineReported(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	_, err := p.red.Open(unexpiredAt(time.Unix(1, 0)), netip.MustParseAddrPort("203.0.113.7:5"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want an error wrapping context.DeadlineExceeded", err)
	}
}
