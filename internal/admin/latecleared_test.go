// The test here looks at a buffer that another goroutine clears, with no
// point where the two meet: the race detector would report that look, so
// it runs without it.

//go:build !race

package admin

import (
	"context"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/testutil"
)

// heldReader gives its line only once release is closed, and hands over
// the buffer it wrote the line into.
type heldReader struct {
	line    string
	release chan struct{}
	buf     chan []byte
}

func (h *heldReader) Read(p []byte) (int, error) {
	<-h.release
	n := copy(p, h.line)
	h.buf <- p[:n]
	return n, nil
}

// Proves SPEC §6 ("Proposed for phase O"): when the prompt is interrupted while it waits, the line that the read left waiting brings in later is cleared once it comes.
func TestPromptClearsLateLine(t *testing.T) {
	h := &heldReader{line: appKey + "\n", release: make(chan struct{}), buf: make(chan []byte, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b, err := readLineCtx(ctx, h, maxKeyInput+1); err == nil || b != nil {
		t.Fatalf("%q %v", b, err)
	}
	close(h.release)
	buf := <-h.buf
	testutil.Eventually(t, 10*time.Second, "the late line cleared", func() bool {
		for _, c := range buf {
			if c != 0 {
				return false
			}
		}
		return true
	})
}
