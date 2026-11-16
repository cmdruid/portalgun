package red

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// Proves SPEC §8: refusals are uniform: for a name with no grant, a name whose machine is offline and a name that does not exist, red closes the connection the same way.
func TestRefusalsLookAlike(t *testing.T) {
	f := newFixture(t, fixtureOpts{})
	p := newPortal(t, "alpha")
	idle := newPortal(t, "idle")
	f.load(f.goodStatement(1),
		f.grantFor(p, 1, "app."+zone, "a.w."+zone),
		f.grantFor(idle, 1, "idle."+zone))
	f.serve()
	f.mustBlue(p, nil)

	type outcome struct {
		n      int
		closed bool // the read ended by a clean close, not by a timeout
		kind   string
	}
	observe := func(sni string) outcome {
		c := f.dial()
		if _, err := c.Write(rawHello(t, sni, nil)); err != nil {
			t.Fatal(err)
		}
		_ = c.SetReadDeadline(time.Now().Add(within))
		n, err := c.Read(make([]byte, 64))
		var ne net.Error
		o := outcome{n: n, closed: err != nil && !(errors.As(err, &ne) && ne.Timeout())}
		switch {
		case errors.Is(err, io.EOF):
			o.kind = "EOF"
		case err != nil:
			o.kind = "other"
		}
		return o
	}
	cases := []struct{ what, sni string }{
		{"a name with no grant", "other." + zone},
		{"a name whose machine is offline", "idle." + zone},
		{"a name that does not exist (under a wildcard, not provisioned)", "zzz.w." + zone},
		{"a name that does not exist (in no zone red serves)", "app.nowhere.test"},
	}
	var first outcome
	for i, c := range cases {
		o := observe(c.sni)
		if o.n != 0 || !o.closed {
			t.Fatalf("%s: %+v; want no bytes and a close", c.what, o)
		}
		if i == 0 {
			first = o
		} else if o != first {
			t.Errorf("%s: %+v differs from the first case's %+v", c.what, o, first)
		}
	}
}
