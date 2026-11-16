package link

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

func sec(n int) time.Duration { return time.Duration(n) * time.Second }

// Proves SPEC §6: zero fields take the defaults, a given field is kept, a
// short session without an idle timeout is its own idle timeout.
func TestFilled(t *testing.T) {
	for _, c := range []struct {
		name     string
		in, want Options
	}{
		{"all zero", Options{}, DefaultOptions()},
		{"given kept", Options{TTL: sec(5), Uses: 4, Session: sec(60), Idle: sec(7), Payload: "p"},
			Options{TTL: sec(5), Uses: 4, Session: sec(60), Idle: sec(7), Payload: "p"}},
		{"short session, no idle", Options{Session: time.Hour},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: time.Hour, Idle: time.Hour}},
		{"session equal to default idle", Options{Session: DefaultIdle},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: DefaultIdle, Idle: DefaultIdle}},
		{"long session, no idle", Options{Session: 48 * time.Hour},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: 48 * time.Hour, Idle: DefaultIdle}},
		{"idle given with default session", Options{Idle: time.Hour},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: DefaultSession, Idle: time.Hour}},
		{"payload alone", Options{Payload: "x"},
			Options{TTL: DefaultTTL, Uses: DefaultUses, Session: DefaultSession, Idle: DefaultIdle, Payload: "x"}},
	} {
		if got := c.in.Filled(); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	if err := DefaultOptions().Filled().Validate(); err != nil {
		t.Errorf("defaults do not validate: %v", err)
	}
	if err := (Options{Session: sec(30)}).Filled().Validate(); err != nil {
		t.Errorf("short session filled does not validate: %v", err)
	}
}

func TestValidate(t *testing.T) {
	var printable []byte
	for c := byte(0x20); c <= 0x7E; c++ {
		printable = append(printable, c)
	}
	for _, c := range []struct {
		name string
		mod  func(*Options)
		ok   bool
	}{
		{"defaults", func(*Options) {}, true},
		// Proves SPEC §6: a link's lifetime is more than 0 and at most 7 days.
		{"ttl zero", func(o *Options) { o.TTL = 0 }, false},
		{"ttl negative", func(o *Options) { o.TTL = -time.Second }, false},
		{"ttl one second", func(o *Options) { o.TTL = time.Second }, true},
		{"ttl max", func(o *Options) { o.TTL = MaxTTL }, true},
		{"ttl max plus a second", func(o *Options) { o.TTL = MaxTTL + time.Second }, false},
		// Proves SPEC §6: uses are from 1 to 10.
		{"uses zero", func(o *Options) { o.Uses = 0 }, false},
		{"uses negative", func(o *Options) { o.Uses = -1 }, false},
		{"uses one", func(o *Options) { o.Uses = 1 }, true},
		{"uses max", func(o *Options) { o.Uses = MaxUses }, true},
		{"uses max plus one", func(o *Options) { o.Uses = MaxUses + 1 }, false},
		// Proves SPEC §6: a session's lifetime is more than 0 and at most 7 days.
		{"session zero", func(o *Options) { o.Session = 0 }, false},
		{"session negative", func(o *Options) { o.Session = -time.Second }, false},
		{"session one second", func(o *Options) { o.Session = time.Second; o.Idle = time.Second }, true},
		{"session max", func(o *Options) { o.Session = MaxSession }, true},
		{"session max plus a second", func(o *Options) { o.Session = MaxSession + time.Second }, false},
		// Proves SPEC §6: the idle timeout is more than 0 and at most the session's lifetime.
		{"idle zero", func(o *Options) { o.Idle = 0 }, false},
		{"idle negative", func(o *Options) { o.Idle = -time.Second }, false},
		{"idle equals session", func(o *Options) { o.Session = time.Hour; o.Idle = time.Hour }, true},
		{"idle one second over session", func(o *Options) { o.Session = time.Hour; o.Idle = time.Hour + time.Second }, false},
		// Proves SPEC §6: each duration is a whole number of seconds.
		{"ttl half second", func(o *Options) { o.TTL = 1500 * time.Millisecond }, false},
		{"ttl nanosecond", func(o *Options) { o.TTL = time.Nanosecond }, false},
		{"session a millisecond over", func(o *Options) { o.Session = time.Hour + time.Millisecond }, false},
		{"idle a nanosecond over", func(o *Options) { o.Idle = time.Minute + time.Nanosecond }, false},
		// Proves SPEC §6 ("Proposed for phase N"): a payload is at most 128 bytes.
		{"payload empty", func(o *Options) { o.Payload = "" }, true},
		{"payload 128", func(o *Options) { o.Payload = strings.Repeat("a", grant.MaxPayload) }, true},
		{"payload 129", func(o *Options) { o.Payload = strings.Repeat("a", grant.MaxPayload+1) }, false},
		// Proves SPEC §6: a payload is printable ASCII.
		{"payload control byte", func(o *Options) { o.Payload = "a\x01b" }, false},
		{"payload NUL", func(o *Options) { o.Payload = "a\x00b" }, false},
		{"payload DEL", func(o *Options) { o.Payload = "a\x7fb" }, false},
		{"payload non-ASCII", func(o *Options) { o.Payload = "hé" }, false},
		{"payload high byte", func(o *Options) { o.Payload = "a\xffb" }, false},
		{"payload newline", func(o *Options) { o.Payload = "a\nb" }, false},
		{"payload tab", func(o *Options) { o.Payload = "a\tb" }, false},
		{"payload tilde", func(o *Options) { o.Payload = "~" }, true},
		{"payload every printable byte", func(o *Options) { o.Payload = strings.TrimSpace(string(printable)) }, true},
		{"payload of 128 quotes", func(o *Options) { o.Payload = strings.Repeat("\"", grant.MaxPayload) }, true},
		// Proves SPEC §6: a payload neither begins nor ends with a space.
		{"payload leading space", func(o *Options) { o.Payload = " a" }, false},
		{"payload trailing space", func(o *Options) { o.Payload = "a " }, false},
		{"payload only a space", func(o *Options) { o.Payload = " " }, false},
		{"payload inner space", func(o *Options) { o.Payload = "a b" }, true},
	} {
		o := DefaultOptions()
		c.mod(&o)
		err := o.Validate()
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrOptions) {
			t.Errorf("%s: err = %v, want ErrOptions", c.name, err)
		}
	}
}
