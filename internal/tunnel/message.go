package tunnel

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
)

// Limits on a hello's formats (Message's doc comment).
const (
	maxFormats = 8
	maxFormat  = 1000
)

// checkMessage applies the rules on which fields each type carries.
func checkMessage(m Message) bool {
	switch m.Type {
	case TypeStatement, TypeGrant, TypeReport:
		return len(m.Formats) == 0 && envelopeOK(m.Envelope) && m.Value == ""
	case TypeHello:
		if len(m.Envelope) != 0 || m.Value != "" || len(m.Formats) < 1 || len(m.Formats) > maxFormats {
			return false
		}
		prev := 0
		for _, f := range m.Formats {
			if f < 1 || f > maxFormat || f <= prev {
				return false
			}
			prev = f
		}
		return true
	case TypeDisplaced:
		return len(m.Formats) == 0 && len(m.Envelope) == 0 && m.Value == ""
	case TypeChallenge, TypeChallengeServed, TypeChallengeWithdraw:
		return len(m.Formats) == 0 && len(m.Envelope) == 0 && valueOK(m.Value)
	}
	return false
}

// valueOK reports whether v is a challenge value: ValueLength characters of
// the base64url alphabet.
func valueOK(v string) bool {
	if len(v) != ValueLength {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// envelopeOK reports whether env is one JSON object written without spare
// space. Its contents are not looked at.
func envelopeOK(env []byte) bool {
	if len(env) < 2 || env[0] != '{' || !json.Valid(env) {
		return false
	}
	var c bytes.Buffer
	if err := json.Compact(&c, env); err != nil {
		return false
	}
	return bytes.Equal(c.Bytes(), env)
}

// encodeMessage is EncodeMessage without the exported wrapper.
func encodeMessage(m Message) ([]byte, error) {
	if !checkMessage(m) {
		return nil, ErrMessage
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, ErrMessage
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) > MaxMessage {
		return nil, ErrMessage
	}
	return out, nil
}

// decodeMessage decodes strictly, validates, re-encodes and requires the
// same bytes back: one spelling.
func decodeMessage(b []byte) (Message, error) {
	if len(b) == 0 || len(b) > MaxMessage || b[0] != '{' {
		return Message{}, ErrMessage
	}
	var m Message
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Message{}, ErrMessage
	}
	if _, err := dec.Token(); err != io.EOF {
		return Message{}, ErrMessage
	}
	again, err := encodeMessage(m)
	if err != nil || !bytes.Equal(again, b) {
		return Message{}, ErrMessage
	}
	// The decoder's buffer is not kept: the envelope is the caller's own.
	if m.Envelope != nil {
		m.Envelope = bytes.Clone(m.Envelope)
	}
	return m, nil
}

// frame returns an encoded message with its four-byte length in front.
func frame(body []byte) []byte {
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out, uint32(len(body)))
	copy(out[4:], body)
	return out
}

// readFrame reads one length-prefixed message body from r without reading
// past it. A declared length above MaxMessage is refused before anything is
// allocated for it. A read error is returned as it is; a refused length as
// ErrMessage.
func readFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxMessage {
		return nil, ErrMessage
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return body, nil
}
