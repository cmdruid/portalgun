package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestAddressLine(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string // "" if refused
	}{
		// Proves SPEC §10: an IPv4 opening line is read.
		{"203.0.113.7:51234\n", "203.0.113.7:51234"},
		// Proves SPEC §10: an IPv6 opening line is read.
		{"[2001:db8::1]:51234\n", "[2001:db8::1]:51234"},
		// Proves SPEC §10: the longest IPv6 form fits the line limit.
		{"[2001:db8:1111:2222:3333:4444:5555:6666]:65535\n", "[2001:db8:1111:2222:3333:4444:5555:6666]:65535"},
		// Proves SPEC §10: the opening line is one spelling: no leading zeros.
		{"203.0.113.07:51234\n", ""},
		// Proves SPEC §10: the opening line is one spelling: no leading zeros in the port.
		{"203.0.113.7:051234\n", ""},
		// Proves SPEC §10: the opening line is one spelling: IPv6 compressed as netip writes it.
		{"[2001:db8:0:0:0:0:0:1]:1\n", ""},
		// Proves SPEC §10: the opening line is one spelling: IPv6 in lower case.
		{"[2001:DB8::1]:1\n", ""},
		// Proves SPEC §10: the opening line carries no zone.
		{"[fe80::1%eth0]:1\n", ""},
		// Proves SPEC §10: the opening line has an address and a port.
		{"203.0.113.7\n", ""},
		// Proves SPEC §10: the opening line has an address and a port.
		{":80\n", ""},
		// Proves SPEC §10: an IPv6 address is bracketed.
		{"2001:db8::1:80\n", ""},
		// Proves SPEC §10: the port is in range.
		{"203.0.113.7:65536\n", ""},
		// Proves SPEC §10: the line ends with a line feed alone.
		{"203.0.113.7:1\r\n", ""},
		// Proves SPEC §10: no spare space on the line.
		{" 203.0.113.7:1\n", ""},
		// Proves SPEC §10: no spare space on the line.
		{"203.0.113.7:1 \n", ""},
		// Proves SPEC §10: the line is not empty.
		{"\n", ""},
		// Proves SPEC §10: an address is not a name.
		{"localhost:80\n", ""},
		// Proves SPEC §10: the line is at most MaxAddressLine bytes.
		{strings.Repeat("1", MaxAddressLine) + "\n", ""},
		// Proves SPEC §10: the line is at most MaxAddressLine bytes, line feed included.
		{"[2001:db8:1111:2222:3333:4444:5555:6666]:" + strings.Repeat("0", MaxAddressLine-42) + "1\n", ""},
		// Proves SPEC §10: a stream that ends before its line feed is refused.
		{"203.0.113.7:1", ""},
	} {
		ap, err := readAddressLine(strings.NewReader(tc.in))
		if tc.want == "" {
			if err == nil {
				t.Errorf("%q accepted as %v", tc.in, ap)
			} else if strings.Contains(err.Error(), "203") {
				t.Errorf("error repeats input: %v", err)
			}
			continue
		}
		if err != nil || ap.String() != tc.want {
			t.Errorf("%q: %v %v", tc.in, ap, err)
		}
	}
}

// Proves SPEC §10: not one byte after the opening line's line feed is lost,
// even when the browser's first bytes arrive in the same write.
func TestAddressLineKeepsWhatFollows(t *testing.T) {
	tlsHello := []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03}
	r := bytes.NewReader(append([]byte("203.0.113.7:51234\n"), tlsHello...))
	if _, err := readAddressLine(r); err != nil {
		t.Fatal(err)
	}
	rest, _ := io.ReadAll(r)
	if !bytes.Equal(rest, tlsHello) {
		t.Fatalf("left %x", rest)
	}

	// The same through a tunnel: line and TLS bytes in one frame.
	b, raw := rawRed(t, fastConfig())
	raw.Write(dataFrame(3, flSYN, append([]byte("[2001:db8::1]:443\n"), tlsHello...)))
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	c, ap, err := b.Accept(ctx)
	if err != nil || ap.String() != "[2001:db8::1]:443" {
		t.Fatalf("%v %v", ap, err)
	}
	got := make([]byte, len(tlsHello))
	if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, tlsHello) {
		t.Fatalf("got %x %v", got, err)
	}
}

// Proves SPEC §10: a stream with a bad, overlong or late opening line is
// closed, and Accept goes on to the next stream.
func TestBadLinesSkipped(t *testing.T) {
	cfg := fastConfig()
	cfg.HandshakeTimeout = 200 * time.Millisecond
	b, raw := rawRed(t, cfg)
	var w bytes.Buffer
	w.Write(dataFrame(3, flSYN, []byte("203.0.113.07:1\n")))                     // not one spelling
	w.Write(dataFrame(5, flSYN, []byte(strings.Repeat("9", MaxAddressLine+10)))) // too long
	w.Write(dataFrame(7, flSYN, []byte("203.0.113.7:")))                         // late: never finished
	w.Write(dataFrame(9, flSYN, []byte("203.0.113.7:9\n")))
	raw.Write(w.Bytes())
	resets := make(chan uint32, 8)
	go readFrames(raw, func(typ byte, flags uint16, id, length uint32) {
		if flags&flRST != 0 {
			resets <- id
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	_, ap, err := b.Accept(ctx)
	if err != nil || ap.Port() != 9 {
		t.Fatalf("%v %v", ap, err)
	}
	got := map[uint32]bool{}
	for len(got) < 3 {
		select {
		case id := <-resets:
			got[id] = true
		case <-ctx.Done():
			t.Fatalf("streams reset: %v; want 3, 5 and 7", got)
		}
	}
	if !got[3] || !got[5] || !got[7] {
		t.Fatalf("streams reset: %v", got)
	}
}

// Proves SPEC §10: the opening-line reader never accepts a line that is not
// one AddrPort spelling, never reads more than MaxAddressLine bytes, and never
// consumes a byte after the line feed.
func FuzzAddressLine(f *testing.F) {
	f.Add([]byte("203.0.113.7:51234\n\x16\x03\x01"))
	f.Add([]byte("[2001:db8::1]:443\nGET / HTTP/1.1\r\n"))
	f.Add([]byte("[fe80::1%eth0]:1\n"))
	f.Add([]byte("203.0.113.07:1\n"))
	f.Add([]byte(strings.Repeat("1", 70)))
	f.Add([]byte("[::ffff:203.0.113.7]:1\nx"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		ap, err := readAddressLine(r)
		consumed := len(data) - r.Len()
		if consumed > MaxAddressLine {
			t.Fatalf("read %d bytes", consumed)
		}
		if err != nil {
			if !errors.Is(err, errAddressLine) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		line := data[:consumed]
		if line[len(line)-1] != '\n' || bytes.IndexByte(line, '\n') != len(line)-1 {
			t.Fatalf("accepted %q", line)
		}
		if ap.String()+"\n" != string(line) || ap.Addr().Zone() != "" {
			t.Fatalf("accepted %q as %v", line, ap)
		}
		// What follows the line is all still there.
		rest, _ := io.ReadAll(r)
		if !bytes.Equal(rest, data[consumed:]) {
			t.Fatal("bytes after the line were lost")
		}
		if _, ok := addressLine(ap); !ok {
			t.Fatal("red would not write a line blue accepts")
		}
	})
}
