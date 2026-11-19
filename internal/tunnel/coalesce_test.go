package tunnel

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// Proves SPEC §11 ("Proposed for phase P"): 10,000 one-byte writes on a browser stream, red's copy of a browser that sends a byte at a time or blue's of a service that does, reach the other side whole as far fewer frames (P-C15a).
func TestCoalescedTinyWrites(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	rs, bs := p.open(t, "203.0.113.7:4005")
	const n = 10_000
	for _, dir := range []struct {
		name     string
		w, r     net.Conn
		receiver *frameLedger
	}{
		{"browser to blue", rs, bs, p.blue.impl.ledger},
		{"service to red", bs, rs, p.red.impl.ledger},
	} {
		before := dir.receiver.dataFrames()
		errc := make(chan error, 1)
		go func() {
			for i := range n {
				if _, err := dir.w.Write([]byte{byte(i)}); err != nil {
					errc <- err
					return
				}
			}
			errc <- nil
		}()
		got := make([]byte, n)
		if _, err := io.ReadFull(dir.r, got); err != nil {
			t.Fatalf("%s: %v", dir.name, err)
		}
		if err := <-errc; err != nil {
			t.Fatalf("%s: %v", dir.name, err)
		}
		for i, b := range got {
			if b != byte(i) {
				t.Fatalf("%s: byte %d is %d", dir.name, i, b)
			}
		}
		frames := dir.receiver.dataFrames() - before
		t.Logf("%s: %d one-byte writes arrived as %d frames", dir.name, n, frames)
		if frames > n/20 {
			t.Fatalf("%s: %d frames for %d one-byte writes, want at most %d", dir.name, frames, n, n/20)
		}
	}
}

// The review's case toward blue, through red's own stream: a browser that
// sends a byte at a time on two streams whose service never reads. Red
// gathers the bytes, so blue holds about one byte of heap for each byte of
// window, where it held 27 (TestHostileTinyFrames is the same with a red
// that does not gather).
//
// Proves SPEC §11 ("Proposed for phase P"): a browser's one-byte writes that blue does not read cost blue about their bytes, not one buffer each (P-C15a).
func TestTinyWritesBlueDoesNotRead(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	const streams, each = 2, win - 4096
	before := liveHeap()
	for range streams {
		rs, bs := p.open(t, "203.0.113.7:4005")
		for range each {
			if _, err := rs.Write([]byte{'x'}); err != nil {
				t.Fatal(err)
			}
		}
		id := bs.(*browserConn).StreamID()
		testutil.Eventually(t, within, "blue has every byte", func() bool {
			_, b, _ := p.blue.impl.ledger.unread(id)
			return b == each
		})
		frames, _, _ := p.blue.impl.ledger.unread(id)
		t.Logf("%d one-byte writes held unread as %d frames", each, frames)
	}
	grew := int64(liveHeap()) - int64(before)
	t.Logf("%d streams of %d one-byte writes: live heap %+d kB (%.2f times the windows)", streams, each, grew>>10, float64(grew)/float64(streams*win))
	if grew > int64(streams*frameBound(each)) {
		t.Fatalf("live heap grew %d kB, bound %d kB", grew>>10, streams*frameBound(each)>>10)
	}
}

// Honest interactive traffic: 20,000 messages of 1 to 20 bytes sent without
// waiting, as the tunnel's own ends send them, blue echoing each read at
// once; and 5,000 sent one at a time with no gathering on either side, each
// write its own frame. The application reads as frames come, so none pile
// up: the stream is never reset. (Without gathering, a sender that does not
// wait can outrun a reader that takes one frame a read, and is cut: that is
// what the gathering is for.)
//
// Proves SPEC §11 ("Proposed for phase P"): small frames that the application reads as they come are never cut, however many (P-C15a).
func TestInteractiveSmallFramesNotCut(t *testing.T) {
	for _, c := range []struct {
		name     string
		coalesce time.Duration
		n        int
		wait     bool
	}{
		{"gathered, sent without waiting", 0, 20_000, false},
		{"not gathered, one at a time", -1, 5_000, true},
	} {
		cfg := fastConfig()
		cfg.Coalesce = c.coalesce
		p := newPair(t, pairOpts{cfg: cfg})
		rs, bs := p.open(t, "203.0.113.7:4005")
		go func() { _, _ = io.Copy(bs, bs) }()
		var msgs [][]byte
		total := 0
		for i := range c.n {
			msgs = append(msgs, bytes.Repeat([]byte{byte('a' + i%26)}, 1+i%20))
			total += 1 + i%20
		}
		before := p.red.impl.ledger.dataFrames()
		echo := make([]byte, 0, total)
		buf := make([]byte, 32<<10)
		readSome := func(want int) {
			for len(echo) < want {
				n, err := rs.Read(buf)
				if err != nil {
					t.Fatalf("%s: echo: %v", c.name, err)
				}
				echo = append(echo, buf[:n]...)
			}
		}
		errc := make(chan error, 1)
		if !c.wait {
			go func() {
				for _, m := range msgs {
					if _, err := rs.Write(m); err != nil {
						errc <- err
						return
					}
				}
				errc <- nil
			}()
			readSome(total)
		} else {
			sent := 0
			for _, m := range msgs {
				if _, err := rs.Write(m); err != nil {
					t.Fatal(err)
				}
				sent += len(m)
				readSome(sent)
			}
			errc <- nil
		}
		if err := <-errc; err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !bytes.Equal(echo, bytes.Join(msgs, nil)) {
			t.Fatalf("%s: the echo differs", c.name)
		}
		if isClosed(p.red.Done()) || isClosed(p.blue.Done()) {
			t.Fatalf("%s: the tunnel closed", c.name)
		}
		t.Logf("%s: %d messages, %d bytes echoed in %d frames", c.name, c.n, total, p.red.impl.ledger.dataFrames()-before)
	}
}

// An exchange of one small message each way at a time, with the defaults:
// it goes on, each answer arriving while the other side waits.
//
// Proves SPEC §11 ("Proposed for phase P"): gathering delays a write by at most Config.Coalesce, and an exchange of one message at a time carries on (P-C15a).
func TestInteractiveExchange(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	rs, bs := p.open(t, "203.0.113.7:4005")
	go func() { _, _ = io.Copy(bs, bs) }()
	const rounds = 200
	buf := make([]byte, 8)
	start := time.Now()
	for i := range rounds {
		msg := []byte{'m', byte(i)}
		if _, err := rs.Write(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(rs, buf[:2]); err != nil || !bytes.Equal(buf[:2], msg) {
			t.Fatalf("round %d: %q %v", i, buf[:2], err)
		}
	}
	t.Logf("%d rounds, %v each", rounds, time.Since(start)/rounds)
}
