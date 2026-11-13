package control

import (
	"bytes"
	"strings"
	"testing"
)

const (
	registerGood = `{"request":"register","name":"wiki.example.test","port":8080,"mode":"link"}`
	cancelGood   = `{"request":"register-cancel","name":"wiki.example.test"}`
)

func TestRegisterRequestSpelling(t *testing.T) {
	n := mustName(t, sampleName)
	// Proves SPEC §10: the register request is written in its one spelling.
	if got := string(RegisterRequest(n, 8080, ModeLink)); got != registerGood {
		t.Fatalf("RegisterRequest wrote %s", got)
	}
	// Proves SPEC §10: the register-cancel request is written in its one spelling.
	if got := string(RegisterCancelRequest(n)); got != cancelGood {
		t.Fatalf("RegisterCancelRequest wrote %s", got)
	}
	// Proves SPEC §10: the register request in its one spelling is accepted, with its port and mode.
	r, err := ParseRequest([]byte(registerGood))
	if err != nil || r.Kind != RequestRegister || r.Name != n || r.Port != 8080 || r.Mode != ModeLink || r.ID != "" || r.TTL != 0 {
		t.Fatalf("parsed %+v, %v", r, err)
	}
	// Proves SPEC §6: the mode open is accepted, and the ends of the port's range.
	for _, b := range [][]byte{RegisterRequest(n, 1, ModeOpen), RegisterRequest(n, 65535, ModeOpen)} {
		if r, err := ParseRequest(b); err != nil || r.Mode != ModeOpen {
			t.Fatalf("%s: %+v, %v", b, r, err)
		}
	}
	// Proves SPEC §10: the register-cancel request in its one spelling is accepted.
	if r, err := ParseRequest([]byte(cancelGood)); err != nil || r.Kind != RequestRegisterCancel || r.Name != n || r.Port != 0 || r.Mode != "" {
		t.Fatalf("parsed %+v, %v", r, err)
	}
	bad := []struct{ what, in string }{
		// Proves SPEC §10: the fields of register in another order are refused.
		{"order", `{"request":"register","name":"wiki.example.test","mode":"link","port":8080}`},
		// Proves SPEC §6: register without a mode is refused (item 10: it must be given).
		{"no mode", `{"request":"register","name":"wiki.example.test","port":8080}`},
		// Proves SPEC §6: register without a port is refused.
		{"no port", `{"request":"register","name":"wiki.example.test","mode":"link"}`},
		// Proves SPEC §6: a mode other than open or link is refused.
		{"mode static", strings.Replace(registerGood, `"link"`, `"static"`, 1)},
		// Proves SPEC §6: a mode is spelled in lower case.
		{"mode capitals", strings.Replace(registerGood, `"link"`, `"Link"`, 1)},
		// Proves SPEC §6: an empty mode is refused.
		{"mode empty", strings.Replace(registerGood, `"link"`, `""`, 1)},
		// Proves SPEC §10: port 0 is refused.
		{"port 0", strings.Replace(registerGood, "8080", "0", 1)},
		// Proves SPEC §10: a port above 65535 is refused.
		{"port 65536", strings.Replace(registerGood, "8080", "65536", 1)},
		// Proves SPEC §10: a negative port is refused.
		{"port negative", strings.Replace(registerGood, "8080", "-1", 1)},
		// Proves SPEC §10: a port with a leading zero is refused.
		{"port leading zero", strings.Replace(registerGood, "8080", "08080", 1)},
		// Proves SPEC §10: a port written as a string is refused.
		{"port string", strings.Replace(registerGood, "8080", `"8080"`, 1)},
		// Proves SPEC §10: a port with a fraction is refused.
		{"port fraction", strings.Replace(registerGood, "8080", "8080.0", 1)},
		// Proves SPEC §6: nothing about identity is taken from the message.
		{"uid", strings.Replace(registerGood, `}`, `,"uid":0}`, 1)},
		// Proves SPEC §6: nothing about identity is taken from the message, in register-cancel either.
		{"cancel uid", strings.Replace(cancelGood, `}`, `,"uid":0}`, 1)},
		// Proves SPEC §10: register-cancel with a port is refused.
		{"cancel port", strings.Replace(cancelGood, `}`, `,"port":8080}`, 1)},
		// Proves SPEC §10: a repeated field is refused.
		{"duplicate", strings.Replace(registerGood, `"port":8080,`, `"port":8080,"port":8080,`, 1)},
		// Proves SPEC §10: a space is refused.
		{"space", strings.Replace(registerGood, `,"port"`, `, "port"`, 1)},
		// Proves SPEC §10: a name in capitals is refused.
		{"capitals", strings.Replace(registerGood, "wiki", "Wiki", 1)},
		// Proves SPEC §10: an escaped spelling of the mode is refused.
		{"escaped mode", strings.Replace(registerGood, `"link"`, `"l`+`\`+`u0069nk"`, 1)},
		// Proves SPEC §10: a trailing line feed is refused.
		{"line feed", registerGood + "\n"},
	}
	for _, tc := range bad {
		if _, err := ParseRequest([]byte(tc.in)); err != ErrRequest {
			t.Errorf("%s: %q: err %v; want ErrRequest", tc.what, tc.in, err)
		}
	}
}

func TestRegisterAnswers(t *testing.T) {
	// Proves SPEC §10: the register answer is written in its one spelling and read back.
	b, err := (&Registered{Registered: sampleID}).Marshal()
	if err != nil || string(b) != `{"registered":"`+sampleID+`"}` {
		t.Fatalf("%s, %v", b, err)
	}
	if r, err := ParseRegistered(b); err != nil || r.Registered != sampleID {
		t.Fatalf("%+v, %v", r, err)
	}
	// Proves SPEC §10: the register-cancel answer is written in its one spelling and read back.
	c, err := (&Cancelled{Cancelled: true}).Marshal()
	if err != nil || string(c) != `{"cancelled":true}` {
		t.Fatalf("%s, %v", c, err)
	}
	if _, err := ParseCancelled(c); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ what, in string }{
		// Proves SPEC §6: a request's identifier is 32 lower-case hex digits, no fewer.
		{"short", `{"registered":"` + sampleID[:31] + `"}`},
		// Proves SPEC §6: a request's identifier is in lower case.
		{"capitals", `{"registered":"` + strings.ToUpper(sampleID) + `"}`},
		// Proves SPEC §10: an extra field is refused.
		{"extra", `{"registered":"` + sampleID + `","x":1}`},
		// Proves SPEC §10: a space is refused.
		{"space", `{"registered": "` + sampleID + `"}`},
		// Proves SPEC §10: a refusal is not a register answer.
		{"refusal", `{"refused":"not allowed"}`},
	} {
		if _, err := ParseRegistered([]byte(tc.in)); err == nil {
			t.Errorf("%s: accepted", tc.what)
		}
	}
	for _, tc := range []struct{ what, in string }{
		// Proves SPEC §10: a cancellation answer says true.
		{"false", `{"cancelled":false}`},
		// Proves SPEC §10: an empty object is not a cancellation answer.
		{"empty", `{}`},
		// Proves SPEC §10: a cancellation answer in another spelling is refused.
		{"string", `{"cancelled":"true"}`},
	} {
		if _, err := ParseCancelled([]byte(tc.in)); err == nil {
			t.Errorf("%s: accepted", tc.what)
		}
	}
}

// Proves SPEC §10: the reasons a request is refused are a fixed list, now
// with those of register and register-cancel.
func TestRegisterRefusals(t *testing.T) {
	for _, reason := range []string{ReasonPortNotYours, ReasonPortNotAllowed, ReasonNameNotAllowed,
		ReasonNameAskedFor, ReasonTooManyRequests, ReasonNoSuchRequest} {
		b, err := (&Refusal{Refused: reason}).Marshal()
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if r, err := ParseRefusal(b); err != nil || r.Refused != reason {
			t.Fatalf("%s: %v", reason, err)
		}
	}
}

// Proves SPEC §10 and AGENTS.md rule 2: a register answer, whatever its
// bytes, never makes the parser panic; one accepted is byte for byte what
// Marshal writes.
func FuzzParseRegistered(f *testing.F) {
	f.Add([]byte(`{"registered":"` + sampleID + `"}`))
	f.Add([]byte(`{"registered":""}`))
	f.Add([]byte(`{"refused":"port not yours"}`))
	f.Add([]byte(`{"cancelled":true}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRegistered(b)
		if err != nil {
			return
		}
		again, err := r.Marshal()
		if err != nil || !bytes.Equal(again, b) || !hexID(r.Registered) {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}

// Proves SPEC §10 and AGENTS.md rule 2: a register-cancel answer, whatever
// its bytes, never makes the parser panic; one accepted is byte for byte
// what Marshal writes.
func FuzzParseCancelled(f *testing.F) {
	f.Add([]byte(`{"cancelled":true}`))
	f.Add([]byte(`{"cancelled":false}`))
	f.Add([]byte(`{"refused":"no such request"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCancelled(b)
		if err != nil {
			return
		}
		again, err := c.Marshal()
		if err != nil || !bytes.Equal(again, b) || !c.Cancelled {
			t.Fatal("accepted an answer Marshal would not write")
		}
	})
}
