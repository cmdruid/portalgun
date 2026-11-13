package bluecmd

import (
	"errors"
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/blue"
	"github.com/cmdruid/portalgun/internal/control"
	"github.com/cmdruid/portalgun/internal/link"
)

func TestRefusalFor(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		// Proves SPEC §6: a caller that may not is told only "not allowed".
		{blue.ErrLinkNotAllowed, control.ReasonNotAllowed},
		// Proves SPEC §6: root and blue's own account are told a name is not a link name in force.
		{blue.ErrNotLinkName, control.ReasonNotLinkName},
		// Proves SPEC §6: a link that could not be saved is "could not be saved".
		{blue.ErrLinkNotSaved, control.ReasonNotSaved},
		// Proves SPEC §6: options beyond the limits are "options not allowed".
		{blue.ErrLinkOptions, control.ReasonOptionsNotAllowed},
		// Proves SPEC §6: a name with its 256 live links is "too many links".
		{blue.ErrLinksFull, control.ReasonTooManyLinks},
		// Proves SPEC §6: an identifier the name lacks is "no such link".
		{blue.ErrNoSuchLink, control.ReasonNoSuchLink},
	} {
		got, err := control.ParseRefusal(refusalFor(c.err))
		if err != nil || got.Refused != c.want {
			t.Errorf("%v: %v %v; want %q", c.err, got, err, c.want)
		}
	}
	// Proves SPEC §10: an error blue does not name gets no answer, never its text.
	if refusalFor(errors.New("SECRET")) != nil {
		t.Fatal("an unknown error was answered")
	}
}

// Proves SPEC §6 and §10: a link-new request's numbers are taken as
// seconds (uses as a count), its payload as it came.
func TestLinkOptionsFromRequest(t *testing.T) {
	got := linkOptions(control.Request{Kind: control.RequestLinkNew, TTL: 3600, Uses: 3, Session: 7200, Idle: 60, Payload: "p"})
	want := link.Options{TTL: time.Hour, Uses: 3, Session: 2 * time.Hour, Idle: time.Minute, Payload: "p"}
	if got != want {
		t.Fatalf("%+v; want %+v", got, want)
	}
	// The largest number a request may carry is still whole seconds.
	big := linkOptions(control.Request{TTL: control.MaxOption})
	if big.TTL != time.Duration(control.MaxOption)*time.Second || big.TTL <= 0 {
		t.Fatalf("the largest lifetime overflowed: %v", big.TTL)
	}
}

// Proves SPEC §6 and §10: a listing becomes a link-list answer that its own
// parser accepts, with times in seconds since 1970 and lifetimes in
// seconds; an empty listing is two empty arrays.
func TestLinkListAnswer(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	const a, s = link.ID("0123456789abcdef0123456789abcdef"), link.ID("fedcba9876543210fedcba9876543210")
	l := link.Listing{
		Links:    []link.Link{{ID: a, Made: t0, Expires: t0.Add(time.Hour), UsesLeft: 2, Session: 2 * time.Hour, Idle: time.Hour}},
		Sessions: []link.Session{{ID: s, Link: a, Made: t0, Expires: t0.Add(2 * time.Hour), Last: t0.Add(time.Minute)}},
	}
	b, err := linkListAnswer(l).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := control.ParseLinkList(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Links[0] != (control.LinkInfo{ID: string(a), Made: 1_800_000_000, Expires: 1_800_003_600, UsesLeft: 2, Session: 7200, Idle: 3600}) {
		t.Fatalf("link %+v", got.Links[0])
	}
	if got.Sessions[0] != (control.SessionInfo{ID: string(s), Link: string(a), Made: 1_800_000_000, Expires: 1_800_007_200, Last: 1_800_000_060}) {
		t.Fatalf("session %+v", got.Sessions[0])
	}
	empty, err := linkListAnswer(link.Listing{}).Marshal()
	if err != nil || string(empty) != `{"links":[],"sessions":[]}` {
		t.Fatalf("empty listing %q %v", empty, err)
	}
}
