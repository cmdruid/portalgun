package tunnel

import (
	"encoding/binary"
	"errors"
)

// The multiplexer's frames, as they pass on the connection (the library's
// const.go): a 12-byte header, of version (0), type, flags, stream
// identifier and length, the last three most significant byte first. A data
// frame is followed by length bytes; the other types carry none (for them
// length is a window delta, a ping's identifier or an error code).
const (
	frameHeaderSize = 12

	frameData         = 0
	frameWindowUpdate = 1
	framePing         = 2
	frameGoAway       = 3

	flagSYN = 1
	flagACK = 2
	flagFIN = 4
	flagRST = 8
)

// frameHeader is one frame's header.
type frameHeader struct {
	typ    uint8
	flags  uint16
	id     uint32
	length uint32
}

// hasBody reports whether length bytes follow the header.
func (h frameHeader) hasBody() bool { return h.typ == frameData }

// errFrame is a frame header the library would refuse too: another version,
// an unknown type, or a data frame longer than the largest receive window.
// It never repeats the bytes.
var errFrame = errors.New("tunnel: malformed multiplexer frame")

// frameScanner finds the frame headers in a stream of bytes handed to it in
// pieces of any size, as they pass on the connection. It keeps no more than
// one header's bytes and a count: a body is skipped, never stored, and its
// declared length is trusted only up to maxStreamWindow, the most the
// library ever lets a peer send on a stream (a longer data frame is refused
// by the library as well).
type frameScanner struct {
	hdr  [frameHeaderSize]byte
	have int    // bytes of hdr collected
	skip uint32 // body bytes still to pass
	err  error
}

// scan reads p and appends to out each header that p completes. After an
// error it reads nothing more and returns the same error.
func (s *frameScanner) scan(p []byte, out []frameHeader) ([]frameHeader, error) {
	for len(p) > 0 && s.err == nil {
		if s.skip > 0 {
			n := uint32(min(len(p), int(min(s.skip, 1<<30))))
			s.skip -= n
			p = p[n:]
			continue
		}
		n := copy(s.hdr[s.have:], p)
		s.have += n
		p = p[n:]
		if s.have < frameHeaderSize {
			break
		}
		s.have = 0
		h, err := parseFrameHeader(s.hdr)
		if err != nil {
			s.err = err
			break
		}
		out = append(out, h)
		if h.hasBody() {
			s.skip = h.length
		}
	}
	return out, s.err
}

// parseFrameHeader reads one header.
func parseFrameHeader(b [frameHeaderSize]byte) (frameHeader, error) {
	h := frameHeader{
		typ:    b[1],
		flags:  binary.BigEndian.Uint16(b[2:4]),
		id:     binary.BigEndian.Uint32(b[4:8]),
		length: binary.BigEndian.Uint32(b[8:12]),
	}
	if b[0] != 0 || h.typ > frameGoAway {
		return frameHeader{}, errFrame
	}
	if h.typ == frameData && h.length > maxStreamWindow {
		return frameHeader{}, errFrame
	}
	return h, nil
}
