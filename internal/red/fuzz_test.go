package red

import (
	"bufio"
	"bytes"
	"net/http"
	"strings"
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

// Proves SPEC §11: whatever request reaches port 80, red redirects only to
// "https://" and a name under its zone followed by "/", never repeats the
// request in an error, and puts nothing outside 0x21 to 0x7E in the location.
func FuzzRedirect(f *testing.F) {
	f.Add("GET /a?b=c HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	f.Add("GET http://evil.test/ HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
	f.Add("GET //evil.test/%0d%0a HTTP/1.1\r\nHost: APP.example.test:80\r\n\r\n")
	f.Add("GET /?\xff HTTP/1.0\r\n\r\n")
	zone, err := names.Parse("example.test")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
		if err != nil {
			return
		}
		loc, reason := redirectLocation(zone, r.Host, r.URL.EscapedPath(), r.URL.RawQuery)
		if reason != "" {
			if loc != "" || (reason != refuseHost && reason != refusePath && reason != refuseLength) {
				t.Fatalf("refusal %q with location %q", reason, loc)
			}
			return
		}
		rest, ok := strings.CutPrefix(loc, "https://")
		host, _, slash := strings.Cut(rest, "/")
		if !ok || !slash || !printable(loc) {
			t.Fatalf("location %q", loc)
		}
		n, err := names.Parse(host)
		if err != nil {
			t.Fatalf("location %q names no valid name", loc)
		}
		if _, under := n.Below(zone); !under {
			t.Fatalf("location %q leaves the zone", loc)
		}
	})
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
