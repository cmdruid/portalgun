package tunnel

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const testValue = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO-_"

// Proves SPEC §8: the three challenge messages round-trip in one spelling.
func TestChallengeMessagesRoundTrip(t *testing.T) {
	if len(testValue) != ValueLength {
		t.Fatalf("setup: %d", len(testValue))
	}
	for typ, want := range map[MessageType]string{
		TypeChallenge:         `{"type":"challenge","value":"` + testValue + `"}`,
		TypeChallengeServed:   `{"type":"challenge-served","value":"` + testValue + `"}`,
		TypeChallengeWithdraw: `{"type":"challenge-withdraw","value":"` + testValue + `"}`,
	} {
		b, err := EncodeMessage(Message{Type: typ, Value: testValue})
		if err != nil || string(b) != want {
			t.Fatalf("%s: %s %v", typ, b, err)
		}
		m, err := DecodeMessage(b)
		if err != nil || m.Type != typ || m.Value != testValue {
			t.Fatalf("%s: %+v %v", typ, m, err)
		}
	}
}

// Proves SPEC §8: a challenge value is 43 characters of the base64url
// alphabet, and a challenge message carries nothing else.
func TestChallengeMessageRefusals(t *testing.T) {
	for _, typ := range []MessageType{TypeChallenge, TypeChallengeServed, TypeChallengeWithdraw} {
		for _, tc := range []struct {
			name string
			m    Message
		}{
			{"no value", Message{Type: typ}},
			{"42 characters", Message{Type: typ, Value: testValue[:42]}},
			{"44 characters", Message{Type: typ, Value: testValue + "a"}},
			{"padding", Message{Type: typ, Value: testValue[:42] + "="}},
			{"plus", Message{Type: typ, Value: testValue[:42] + "+"}},
			{"slash", Message{Type: typ, Value: testValue[:42] + "/"}},
			{"space", Message{Type: typ, Value: testValue[:42] + " "}},
			{"non-ASCII", Message{Type: typ, Value: testValue[:41] + "é"}},
			{"with envelope", Message{Type: typ, Value: testValue, Envelope: []byte(`{}`)}},
			{"with formats", Message{Type: typ, Value: testValue, Formats: []int{1}}},
		} {
			t.Run(string(typ)+" "+tc.name, func(t *testing.T) {
				if _, err := EncodeMessage(tc.m); !errors.Is(err, ErrMessage) {
					t.Fatalf("got %v", err)
				}
			})
		}
	}
	// Proves SPEC §8: only the challenge messages carry a value.
	for _, m := range []Message{
		{Type: TypeGrant, Envelope: []byte(`{}`), Value: testValue},
		{Type: TypeHello, Formats: []int{1}, Value: testValue},
		{Type: TypeDisplaced, Value: testValue},
	} {
		if _, err := EncodeMessage(m); !errors.Is(err, ErrMessage) {
			t.Fatalf("%s with a value: %v", m.Type, err)
		}
	}
	for _, in := range []string{
		`{"type":"challenge","value":"` + testValue[:42] + `"}`,
		`{"type":"challenge","value":"` + testValue + `","x":1}`,
		`{"type":"challenge","value":"` + testValue + `","value":"` + testValue + `"}`,
		`{"type":"challenge","value":"` + strings.Replace(testValue, "a", "\\u0061", 1) + `"}`,
		`{"type":"challenge","value":"` + testValue + `","envelope":{}}`,
		`{"type":"challenge-served","value":null}`,
		`{"type":"challenge-withdraw"}`,
		`{"type":"hello","formats":[1],"value":"` + testValue + `"}`,
	} {
		if _, err := DecodeMessage([]byte(in)); !errors.Is(err, ErrMessage) {
			t.Fatalf("%s: %v", in, err)
		}
	}
}

// Proves SPEC §8: blue sends challenge and challenge-withdraw, red sends
// challenge-served, and each is received by the other side.
func TestChallengeMessagesTravel(t *testing.T) {
	p := newPair(t, pairOpts{cfg: fastConfig()})
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	for _, typ := range []MessageType{TypeChallenge, TypeChallengeWithdraw} {
		if err := p.blue.Send(ctx, Message{Type: typ, Value: testValue}); err != nil {
			t.Fatal(err)
		}
		m, err := p.red.Receive(ctx)
		if err != nil || m.Type != typ || m.Value != testValue {
			t.Fatalf("%s: %+v %v", typ, m, err)
		}
		if err := p.red.Send(ctx, Message{Type: typ, Value: testValue}); !errors.Is(err, ErrMessage) {
			t.Fatalf("red sent a %s: %v", typ, err)
		}
	}
	if err := p.red.Send(ctx, Message{Type: TypeChallengeServed, Value: testValue}); err != nil {
		t.Fatal(err)
	}
	m, err := p.blue.Receive(ctx)
	if err != nil || m.Type != TypeChallengeServed || m.Value != testValue {
		t.Fatalf("served: %+v %v", m, err)
	}
	if err := p.blue.Send(ctx, Message{Type: TypeChallengeServed, Value: testValue}); !errors.Is(err, ErrMessage) {
		t.Fatalf("blue sent a challenge-served: %v", err)
	}
	if isClosed(p.red.Done()) || isClosed(p.blue.Done()) {
		t.Fatal("a refused Send closed the tunnel")
	}
}

// Proves SPEC §8: a challenge-served from blue closes the tunnel, and a
// challenge or challenge-withdraw from red does.
func TestChallengeFromTheWrongSideCloses(t *testing.T) {
	for _, tc := range []struct {
		name string
		to   string
		m    Message
	}{
		{"blue sends served", "red", Message{Type: TypeChallengeServed, Value: testValue}},
		{"red sends challenge", "blue", Message{Type: TypeChallenge, Value: testValue}},
		{"red sends withdraw", "blue", Message{Type: TypeChallengeWithdraw, Value: testValue}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPair(t, pairOpts{cfg: fastConfig()})
			body, err := EncodeMessage(tc.m)
			if err != nil {
				t.Fatal(err)
			}
			var c *core
			var recv func(context.Context) (Message, error)
			if tc.to == "blue" {
				c, recv = p.red.impl.core, p.blue.Receive
			} else {
				c, recv = p.blue.impl.core, p.red.Receive
			}
			if _, err := c.ctl.Write(frame(body)); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), within)
			defer cancel()
			if _, err := recv(ctx); !errors.Is(err, ErrMessage) {
				t.Fatalf("got %v", err)
			}
		})
	}
}
