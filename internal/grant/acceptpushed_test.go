package grant

import (
	"errors"
	"reflect"
	"testing"
)

// pushedAt builds a judged file by hand: a statement with these numbers and
// payload, and one grant for each signing time in grants, all kept by
// OpenPushed. AcceptPushed looks at nothing else.
func pushedAt(serial, signed, expires int64, payload string, grants ...int64) *Pushed {
	p := &Pushed{
		Statement:        &Statement{Format: 1, Serial: serial, Signed: signed, Expires: expires},
		StatementPayload: []byte(payload),
		Grants:           []PushedGrant{},
		Rejected:         []Rejected{},
	}
	for _, s := range grants {
		p.Grants = append(p.Grants, PushedGrant{Grant: &Grant{Serial: serial, Signed: s, Expires: expires}})
	}
	return p
}

func TestAcceptPushedTable(t *testing.T) {
	const (
		now     = tNow
		signed  = tNow - 10
		expires = tNow + 1000
	)
	held := Accepted{Serial: 100, Hash: Hash([]byte("statement 100"))}
	rows := []struct {
		name string
		p    *Pushed
		held Accepted
		want error
	}{
		// Proves SPEC §10: red refuses a file whose statement is valid for longer than the longest lifetime.
		{"lifetime", pushedAt(101, signed, signed+MaxLifetime+1, "s", signed), held, ErrLifetime},
		// Proves SPEC §10: red refuses a file whose statement was signed more than two minutes ahead of its clock.
		{"signed ahead", pushedAt(101, now+FutureSkew+1, expires, "s", now+FutureSkew+1), held, ErrFuture},
		// Proves SPEC §10: red refuses a file whose statement has expired by its clock.
		{"expired", pushedAt(101, signed, now, "s", signed), held, ErrExpired},
		// Proves SPEC §10: red refuses a file whose statement's serial number is more than a day ahead of its clock.
		{"serial ahead", pushedAt(now+SerialAhead+1, signed, expires, "s", signed), held, ErrSerialAhead},
		// Proves SPEC §10: red refuses a file whose statement has a lower serial number than the one it holds.
		{"serial lower", pushedAt(99, signed, expires, "s", signed), held, ErrSerialLower},
		// Proves SPEC §10: the same serial number is accepted only for the same statement.
		{"serial reused", pushedAt(100, signed, expires, "another statement", signed), held, ErrSerialReused},
		// Proves SPEC §10: the identical file again is accepted.
		{"same statement", pushedAt(100, signed, expires, "statement 100", signed), held, nil},
		// Proves SPEC §10: a newer statement is accepted.
		{"newer", pushedAt(101, signed, expires, "s", signed), held, nil},
		// Proves SPEC §10: a red that holds nothing accepts any file within the rules of time.
		{"nothing held", pushedAt(1, signed, expires, "s", signed), Accepted{}, nil},
	}
	for _, r := range rows {
		before := len(r.p.Grants)
		got, err := AcceptPushed(r.p, r.held, now)
		if !errors.Is(err, r.want) || (r.want == nil) != (err == nil) {
			t.Errorf("%s: err %v, want %v", r.name, err, r.want)
			continue
		}
		if err != nil {
			if got != r.held {
				t.Errorf("%s: refused, but returned %+v; want held unchanged", r.name, got)
			}
			if len(r.p.Grants) != before || len(r.p.Rejected) != 0 {
				t.Errorf("%s: refused, but the file was changed", r.name)
			}
			continue
		}
		want := Accepted{Serial: r.p.Statement.Serial, Hash: Hash(r.p.StatementPayload)}
		if got != want {
			t.Errorf("%s: returned %+v, want %+v", r.name, got, want)
		}
		if len(r.p.Grants) != before {
			t.Errorf("%s: %d grants kept, want %d", r.name, len(r.p.Grants), before)
		}
	}
}

// Proves SPEC §10: a grant whose signing time is not the statement's is left out, at its place in the file, and the others are kept.
func TestAcceptPushedOldGrantBesideNewStatement(t *testing.T) {
	const signed = tNow - 10
	// Grants at places 0, 2 and 4 passed OpenPushed; 1 and 3 it left out.
	// The grant at place 2 was signed in an earlier push.
	p := pushedAt(101, signed, tNow+1000, "s", signed, signed-3600, signed)
	early := errors.New("left out by OpenPushed")
	p.Rejected = []Rejected{{Index: 1, Err: early}, {Index: 3, Err: early}}
	kept := []*Grant{p.Grants[0].Grant, p.Grants[2].Grant}
	if _, err := AcceptPushed(p, Accepted{}, tNow); err != nil {
		t.Fatal(err)
	}
	if len(p.Grants) != 2 || p.Grants[0].Grant != kept[0] || p.Grants[1].Grant != kept[1] {
		t.Errorf("kept %d grants; want the two signed with the statement, in order", len(p.Grants))
	}
	want := []Rejected{{Index: 1, Err: early}, {Index: 2, Err: ErrOtherPush}, {Index: 3, Err: early}}
	if !reflect.DeepEqual(p.Rejected, want) {
		t.Errorf("rejected %v, want %v", p.Rejected, want)
	}
	if !errors.Is(ErrOtherPush, ErrInvalid) {
		t.Error("ErrOtherPush is not an ErrInvalid")
	}
	if !fixedError(ErrOtherPush) {
		t.Errorf("ErrOtherPush's text is not fixed: %q", ErrOtherPush)
	}
}

// Proves SPEC §10: a file with the statement red holds and fewer of its grants is accepted.
//
// It is a subset of the very push red holds. Dropping a grant from a file is
// not prevented: the statement does not list its grants, and closing that is
// a change of format left for later (SPEC §10, "what remains"); check
// reports the machine cut off.
func TestAcceptPushedSubsetOfSamePush(t *testing.T) {
	const signed = tNow - 10
	whole := pushedAt(100, signed, tNow+1000, "statement 100", signed, signed)
	held, err := AcceptPushed(whole, Accepted{}, tNow)
	if err != nil {
		t.Fatal(err)
	}
	fewer := pushedAt(100, signed, tNow+1000, "statement 100", signed)
	if _, err := AcceptPushed(fewer, held, tNow); err != nil {
		t.Errorf("a subset of the same push: %v", err)
	}
	if len(fewer.Grants) != 1 || len(fewer.Rejected) != 0 {
		t.Errorf("kept %d, left out %d; want the one grant kept", len(fewer.Grants), len(fewer.Rejected))
	}
}

// Proves SPEC §10: a stored file has its grants of other pushes left out without any rule of time.
func TestKeepSamePushIgnoresTime(t *testing.T) {
	// Expired long ago, by any clock: KeepSamePush does not look.
	p := pushedAt(5, 100, 200, "s", 100, 99)
	KeepSamePush(p)
	if len(p.Grants) != 1 || len(p.Rejected) != 1 || p.Rejected[0].Index != 1 || p.Rejected[0].Err != ErrOtherPush {
		t.Errorf("kept %d, rejected %v; want the second grant left out", len(p.Grants), p.Rejected)
	}
	KeepSamePush(nil) // does not panic
}

// Proves SPEC §10: a nil file is refused and nothing is held from it.
func TestAcceptPushedNil(t *testing.T) {
	held := Accepted{Serial: 1, Hash: "x"}
	if got, err := AcceptPushed(nil, held, tNow); err == nil || got != held {
		t.Errorf("nil file: %+v, %v", got, err)
	}
}
