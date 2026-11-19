package tunnel

import (
	"bytes"
	"errors"
	"testing"
)

func TestFrameScanner(t *testing.T) {
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	rows := []struct {
		name string
		in   []byte
		want []frameHeader
		err  error
	}{
		// Proves SPEC §11 ("Proposed for phase P"): the frame headers are read as the library reads them, a data frame's body skipped (P-C15a).
		{name: "a data frame's body is skipped, the next header read",
			in:   cat(dataFrame(3, flSYN, []byte("abc")), frameHdr(frWindow, flACK, 3, 9)),
			want: []frameHeader{{typ: frameData, flags: flagSYN, id: 3, length: 3}, {typ: frameWindowUpdate, flags: flagACK, id: 3, length: 9}}},
		// Proves SPEC §11 ("Proposed for phase P"): a window update, a ping and a go-away carry no body (P-C15a).
		{name: "other types carry no body, whatever their length",
			in: cat(frameHdr(frWindow, 0, 5, 1<<20), frameHdr(frPing, flSYN, 0, 7), frameHdr(3, 0, 0, 1)),
			want: []frameHeader{{typ: frameWindowUpdate, id: 5, length: 1 << 20}, {typ: framePing, flags: flagSYN, length: 7},
				{typ: frameGoAway, length: 1}}},
		// Proves SPEC §11 ("Proposed for phase P"): a header cut short waits for its other bytes (P-C15a).
		{name: "a header cut short is not reported", in: frameHdr(frData, 0, 3, 4)[:11]},
		// Proves SPEC §11 ("Proposed for phase P"): a data frame of no bytes has no body (P-C15a).
		{name: "an empty data frame", in: cat(frameHdr(frData, flFIN, 3, 0), frameHdr(frData, 0, 3, 1), []byte{1}),
			want: []frameHeader{{typ: frameData, flags: flagFIN, id: 3}, {typ: frameData, id: 3, length: 1}}},
		// Proves SPEC §11 ("Proposed for phase P"): a header of another version is refused (P-C15a).
		{name: "another version", in: append([]byte{1}, frameHdr(frData, 0, 3, 0)[1:]...), err: errFrame},
		// Proves SPEC §11 ("Proposed for phase P"): a header of an unknown type is refused (P-C15a).
		{name: "an unknown type", in: frameHdr(4, 0, 3, 0), err: errFrame},
		// Proves SPEC §11 ("Proposed for phase P"): a data frame longer than the largest window is refused, never trusted (P-C15a).
		{name: "a data frame longer than the largest window", in: frameHdr(frData, 0, 3, maxStreamWindow+1), err: errFrame},
		// Proves SPEC §11 ("Proposed for phase P"): a data frame of the largest window is passed over (P-C15a).
		{name: "a data frame of the largest window", in: cat(frameHdr(frData, 0, 3, maxStreamWindow), frameHdr(frData, 0, 3, 0)),
			want: []frameHeader{{typ: frameData, id: 3, length: maxStreamWindow}}},
		// Proves SPEC §11 ("Proposed for phase P"): after a refusal nothing more is read (P-C15a).
		{name: "nothing after a refusal", in: cat(frameHdr(9, 0, 3, 0), frameHdr(frWindow, 0, 3, 0)), err: errFrame},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			// Whole, and a byte at a time: the same headers.
			for _, step := range []int{len(r.in), 1, 5} {
				var s frameScanner
				var got []frameHeader
				var err error
				for i := 0; i < len(r.in); i += step {
					got, err = s.scan(r.in[i:min(i+step, len(r.in))], got)
				}
				if !errors.Is(err, r.err) {
					t.Fatalf("step %d: error %v, want %v", step, err, r.err)
				}
				if len(got) != len(r.want) {
					t.Fatalf("step %d: %+v, want %+v", step, got, r.want)
				}
				for i := range got {
					if got[i] != r.want[i] {
						t.Fatalf("step %d: %+v, want %+v", step, got, r.want)
					}
				}
			}
		})
	}
}

// maxFuzzFrames is the most input FuzzFrameScanner takes.
const maxFuzzFrames = 64 << 10

// Proves SPEC §11 ("Proposed for phase P"): the frame scanner never fails on any bytes, reads the same headers in pieces of any size, and never reports a data frame longer than the largest window (P-C15a).
func FuzzFrameScanner(f *testing.F) {
	f.Add(dataFrame(3, flSYN, []byte("203.0.113.7:1\n")), uint8(1))
	f.Add(append(frameHdr(frWindow, flACK, 1, 0), frameHdr(frPing, flSYN, 0, 3)...), uint8(5))
	f.Add(frameHdr(frData, 0, 3, 0xFFFFFFF0), uint8(12))
	f.Fuzz(func(t *testing.T, in []byte, step uint8) {
		if len(in) > maxFuzzFrames {
			return
		}
		var whole frameScanner
		want, werr := whole.scan(in, nil)
		var s frameScanner
		var got []frameHeader
		var err error
		n := max(int(step), 1)
		for i := 0; i < len(in); i += n {
			got, err = s.scan(in[i:min(i+n, len(in))], got)
		}
		if (err == nil) != (werr == nil) || len(got) != len(want) {
			t.Fatalf("in pieces of %d: %d headers, %v; whole: %d, %v", n, len(got), err, len(want), werr)
		}
		for i, h := range got {
			if h != want[i] {
				t.Fatalf("header %d: %+v, whole %+v", i, h, want[i])
			}
			if h.typ > frameGoAway || h.typ == frameData && h.length > maxStreamWindow {
				t.Fatalf("header %d passed: %+v", i, h)
			}
		}
		if len(want) > len(in)/frameHeaderSize {
			t.Fatalf("%d headers in %d bytes", len(want), len(in))
		}
		if err != nil && err != errFrame {
			t.Fatalf("error %v", err)
		}
	})
}
