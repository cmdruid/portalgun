package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// Proves SPEC §10: each control message type round-trips in its one spelling.
func TestMessageRoundTrip(t *testing.T) {
	for _, m := range []Message{
		{Type: TypeStatement, Envelope: []byte(`{"payload":"YQ","signature":"Yg"}`)},
		{Type: TypeGrant, Envelope: []byte(`{"a":[1,2,3],"b":{"c":null}}`)},
		{Type: TypeReport, Envelope: []byte(`{"x":"<&>é"}`)},
		{Type: TypeHello},
		{Type: TypeDisplaced},
	} {
		b, err := EncodeMessage(m)
		if err != nil {
			t.Fatalf("%v: %v", m, err)
		}
		got, err := DecodeMessage(b)
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		again, err := EncodeMessage(got)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("%s: re-encoded as %s", b, again)
		}
	}
	b, _ := EncodeMessage(Message{Type: TypeHello})
	if string(b) != `{"type":"hello"}` {
		t.Fatalf("spelling %s", b)
	}
	b, _ = EncodeMessage(Message{Type: TypeGrant, Envelope: []byte(`{"a":"<"}`)})
	if string(b) != `{"type":"grant","envelope":{"a":"<"}}` {
		t.Fatalf("spelling %s", b)
	}
	b, _ = EncodeMessage(Message{Type: TypeDisplaced})
	if string(b) != `{"type":"displaced"}` {
		t.Fatalf("spelling %s", b)
	}
}

func TestEncodeMessageRefusals(t *testing.T) {
	long := []byte(`{"a":"` + strings.Repeat("x", MaxMessage) + `"}`)
	for _, tc := range []struct {
		name string
		m    Message
	}{
		// Proves SPEC §10: a message's type is one of the four.
		{"unknown type", Message{Type: "goodbye", Envelope: []byte(`{}`)}},
		// Proves SPEC §10: a message's type is one of the four.
		{"empty type", Message{Envelope: []byte(`{}`)}},
		// Proves SPEC §10: a statement carries an envelope.
		{"statement without envelope", Message{Type: TypeStatement}},
		// Proves SPEC §10: a report carries an envelope.
		{"report without envelope", Message{Type: TypeReport}},
		// Proves SPEC §10: a hello carries no envelope.
		{"hello with envelope", Message{Type: TypeHello, Envelope: []byte(`{}`)}},
		// Proves SPEC §5: a displaced message carries no envelope.
		{"displaced with envelope", Message{Type: TypeDisplaced, Envelope: []byte(`{}`)}},
		// Proves SPEC §10: an envelope is a JSON object.
		{"envelope an array", Message{Type: TypeGrant, Envelope: []byte(`[]`)}},
		// Proves SPEC §10: an envelope is a JSON object.
		{"envelope a string", Message{Type: TypeGrant, Envelope: []byte(`"x"`)}},
		// Proves SPEC §10: an envelope is a JSON object.
		{"envelope null", Message{Type: TypeGrant, Envelope: []byte(`null`)}},
		// Proves SPEC §10: an envelope is valid JSON.
		{"envelope not JSON", Message{Type: TypeGrant, Envelope: []byte(`{a}`)}},
		// Proves SPEC §10: an envelope is a single JSON object.
		{"envelope two objects", Message{Type: TypeGrant, Envelope: []byte(`{}{}`)}},
		// Proves SPEC §10: an envelope has no spare space.
		{"envelope with spaces", Message{Type: TypeGrant, Envelope: []byte(`{"a": 1}`)}},
		// Proves SPEC §10: an envelope has no spare space.
		{"envelope with trailing newline", Message{Type: TypeGrant, Envelope: []byte("{}\n")}},
		// Proves SPEC §10: an envelope has no spare space.
		{"envelope with leading space", Message{Type: TypeGrant, Envelope: []byte(" {}")}},
		// Proves SPEC §10: a message is at most MaxMessage bytes.
		{"too long", Message{Type: TypeGrant, Envelope: long}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := EncodeMessage(tc.m); !errors.Is(err, ErrMessage) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestDecodeMessageRefusals(t *testing.T) {
	longOK := `{"type":"grant","envelope":{"a":"` + strings.Repeat("x", MaxMessage-36) + `"}}`
	if len(longOK) != MaxMessage {
		t.Fatalf("setup: %d", len(longOK))
	}
	if _, err := DecodeMessage([]byte(longOK)); err != nil {
		t.Fatalf("a message of exactly MaxMessage bytes: %v", err)
	}
	for _, tc := range []struct{ name, in string }{
		// Proves SPEC §10: a message is at most MaxMessage bytes.
		{"one byte too long", `{"type":"grant","envelope":{"a":"` + strings.Repeat("x", MaxMessage-35) + `"}}`},
		// Proves SPEC §10: a control message is not empty.
		{"empty", ``},
		// Proves SPEC §10: a control message is a JSON object.
		{"null", `null`},
		// Proves SPEC §10: a control message has no spare space.
		{"leading space", ` {"type":"hello"}`},
		// Proves SPEC §10: a control message has no spare space.
		{"trailing newline", "{\"type\":\"hello\",}\n"},
		// Proves SPEC §10: a control message has no spare space.
		{"inner space", `{"type": "hello"}`},
		// Proves SPEC §10: a control message has no unknown fields.
		{"unknown field", `{"type":"hello","x":1}`},
		// Proves SPEC §10: a control message has no repeated fields.
		{"repeated field", `{"type":"hello","type":"hello"}`},
		// Proves SPEC §10: field names are spelled exactly.
		{"field name case", `{"Type":"hello"}`},
		// Proves SPEC §10: strings are in one spelling.
		{"escaped type", `{"type":"hell` + "\\u006f" + `"}`},
		// Proves SPEC §10: an envelope is a JSON object.
		{"envelope null", `{"type":"grant","envelope":null}`},
		// Proves SPEC §10: an envelope is a JSON object.
		{"envelope array", `{"type":"grant","envelope":[]}`},
		// Proves SPEC §10: an envelope has no spare space.
		{"envelope with space", `{"type":"grant","envelope":{"a": 1}}`},
		// Proves SPEC §10: a message's type is known.
		{"unknown type", `{"type":"bye","envelope":{}}`},
		// Proves SPEC §10: a message is one JSON value.
		{"two values", `{"type":"hello"}{}`},
		// Proves SPEC §10: a message is complete.
		{"truncated", `{"type":"hello"`},
		// Proves SPEC §10: a message is valid UTF-8 JSON (no stray bytes).
		{"stray byte", "{\"type\":\"hello\",}\x00"},
		// Proves SPEC §10: a hello carries no envelope.
		{"hello with envelope", `{"type":"hello","envelope":{}}`},
		// Proves SPEC §5: a displaced message carries no envelope.
		{"displaced with envelope", `{"type":"displaced","envelope":{}}`},
		// Proves SPEC §5: a displaced message has no unknown fields.
		{"displaced with a reason", `{"type":"displaced","reason":"x"}`},
		// Proves SPEC §5: a displaced message is spelled in one way.
		{"displaced with space", `{"type":"displaced" }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := DecodeMessage([]byte(tc.in)); !errors.Is(err, ErrMessage) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// Proves SPEC §10: a refusal never repeats the bytes received.
func TestMessageErrorsDoNotRepeatInput(t *testing.T) {
	_, err := DecodeMessage([]byte(`{"type":"SECRET-INPUT"}`))
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("got %v", err)
	}
}

// Proves SPEC §11: a reader refuses a declared length above MaxMessage before
// allocating for it, and a truncated message is an error.
func TestReadFrameLimits(t *testing.T) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxMessage+1)
	if _, err := readFrame(bytes.NewReader(hdr[:])); !errors.Is(err, ErrMessage) {
		t.Fatalf("over the limit: %v", err)
	}
	binary.BigEndian.PutUint32(hdr[:], 0xFFFFFFFF)
	allocs := testing.AllocsPerRun(10, func() { _, _ = readFrame(bytes.NewReader(hdr[:])) })
	if allocs > 2 {
		t.Fatalf("%v allocations for a refused length", allocs)
	}
	body, _ := EncodeMessage(Message{Type: TypeHello})
	f := frame(body)
	if _, err := readFrame(bytes.NewReader(f[:len(f)-1])); err == nil || errors.Is(err, ErrMessage) {
		t.Fatalf("truncated: %v", err)
	}
	r := bytes.NewReader(append(f, 'x'))
	got, err := readFrame(r)
	if err != nil || !bytes.Equal(got, body) || r.Len() != 1 {
		t.Fatalf("read past the message: %v, %d left", err, r.Len())
	}
}

// Proves SPEC §10: DecodeMessage never panics, refuses only with ErrMessage,
// and accepts only what EncodeMessage writes byte for byte.
func FuzzDecodeMessage(f *testing.F) {
	for _, m := range []Message{
		{Type: TypeStatement, Envelope: testStatement},
		{Type: TypeGrant, Envelope: []byte(`{"a":[1,{"b":"é"}]}`)},
		{Type: TypeReport, Envelope: []byte(`{}`)},
		{Type: TypeHello},
		{Type: TypeDisplaced},
		{Type: TypeChallenge, Value: testValue},
		{Type: TypeChallengeServed, Value: testValue},
		{Type: TypeChallengeWithdraw, Value: testValue},
	} {
		b, _ := EncodeMessage(m)
		f.Add(b)
	}
	f.Add([]byte(`{"type":"displaced","envelope":{}}`))
	f.Add([]byte(`{"type":"challenge","value":"` + testValue[:42] + `"}`))
	f.Add([]byte(`{"type":"challenge","value":"` + testValue + `","envelope":{}}`))
	f.Add([]byte(`{"type":"hello","type":"hello"}`))
	f.Add([]byte(`{"type":"grant","envelope":{"a": 1}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := DecodeMessage(data)
		if err != nil {
			if !errors.Is(err, ErrMessage) || err.Error() != ErrMessage.Error() {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		again, err := EncodeMessage(m)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("accepted input does not re-encode to itself: %v", err)
		}
		if !checkMessage(m) {
			t.Fatal("accepted a message that breaks its type's rules")
		}
	})
}
