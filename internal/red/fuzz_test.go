package red

import (
	"bytes"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/tunnel"
)

// countingReader gives data and counts what was read.
type countingReader struct {
	r *bytes.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// Proves SPEC §10: whatever a client sends first, the hello reader never
// panics, never reads past its bound, returns, and yields only valid names.
func FuzzHello(f *testing.F) {
	f.Add(rawHello(f, "app.example.test", nil))
	f.Add(rawHello(f, "App.Example.Test", []string{"h2", "http/1.1"}))
	f.Add(rawHello(f, "tunnel.example.test", []string{tunnel.Protocol}))
	f.Add(rawHello(f, "a\x01b.example.test", nil))
	f.Add(rawHello(f, "", nil))
	f.Add([]byte("GET / HTTP/1.1\r\n\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00, 0xff, 0xf0})
	const limit = 4096 // small, so that the fuzzer can cross it
	f.Fuzz(func(t *testing.T, data []byte) {
		cr := &countingReader{r: bytes.NewReader(data)}
		type result struct {
			h   hello
			rec []byte
			err error
		}
		done := make(chan result, 1)
		go func() {
			h, rec, err := readHello(cr, limit)
			done <- result{h, rec, err}
		}()
		var res result
		select {
		case res = <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("readHello did not return")
		}
		if cr.n > limit {
			t.Fatalf("read %d bytes, past the bound", cr.n)
		}
		if res.err != nil {
			if !res.h.name.IsZero() || res.rec != nil {
				t.Fatal("a refusal returned a name or bytes")
			}
			return
		}
		n, err := names.Parse(res.h.name.String())
		if err != nil || n != res.h.name {
			t.Fatal("yielded a name that is not valid")
		}
		if !bytes.Equal(res.rec, data[:len(res.rec)]) {
			t.Fatal("recording is not what was read")
		}
	})
}
