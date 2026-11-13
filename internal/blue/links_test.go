package blue

import (
	"testing"
	"time"

	"github.com/cmdruid/portalgun/internal/grant"
)

const passwdSample = "root:x:0:0:root:/root:/bin/bash\n" +
	"svc:x:1001:1001::/home/svc:/bin/sh\n" +
	"other:x:1002:1002::/home/other:/bin/sh\n"

func TestAccountHolds(t *testing.T) {
	for _, c := range []struct {
		name   string
		passwd string
		user   string
		uid    uint32
		want   bool
	}{
		// Proves SPEC §6: a number that belongs to the name, and to no other entry, holds.
		{"holds", passwdSample, "svc", 1001, true},
		// Proves SPEC §6: an entry may have fewer than seven fields; three are enough.
		{"three fields", "svc:x:1001", "svc", 1001, true},
		// Proves SPEC §6: a name missing from the account file holds nothing.
		{"missing name", passwdSample, "gone", 1001, false},
		// Proves SPEC §6: the right name with another number does not hold.
		{"right name wrong number", passwdSample, "svc", 1002, false},
		// Proves SPEC §6: a number carried by a second entry with another name does not hold.
		{"number on a second entry", passwdSample + "intruder:x:1001:1001::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: a number given to another name, the account removed, does not hold.
		{"number given to another", "root:x:0:0::/:/bin/sh\nnewcomer:x:1001:1001::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: a name that appears twice does not hold.
		{"name twice", passwdSample + "svc:x:1001:1001::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: a name twice with different numbers does not hold.
		{"name twice other number", passwdSample + "svc:x:1003:1003::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: a line with fewer than three fields is ignored.
		{"short line ignored", "svc:x\n" + passwdSample, "svc", 1001, true},
		// Proves SPEC §6: a short line does not count as an entry of the name.
		{"only a short line", "svc:1001\n", "svc", 1001, false},
		// Proves SPEC §6: a number with a sign is not a number.
		{"sign", "svc:x:+1001:1001::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: a number with a space is not a number.
		{"space", "svc:x: 1001:1001::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: a number with leading text is not a number.
		{"leading text", "svc:x:u1001:1001::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: a number beyond 32 bits is not a number.
		{"too large", "svc:x:4294968297:1001::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: an empty number is not a number.
		{"empty number", "svc:x::1001::/:/bin/sh\n", "svc", 1001, false},
		// Proves SPEC §6: a malformed line carrying the number does not count against the name.
		{"malformed line with the number", passwdSample + "bad:x:+1001\n", "svc", 1001, true},
		// Proves SPEC §6: an empty file holds no account.
		{"empty file", "", "svc", 1001, false},
		// Proves SPEC §6: an empty name holds nothing.
		{"empty name", ":x:1001:1001::/:/bin/sh\n", "", 1001, false},
		// Proves SPEC §6: a line with a carriage return is not a match for the name.
		{"carriage return", "svc\r:x:1001:1001\n", "svc", 1001, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := accountHolds([]byte(c.passwd), c.user, c.uid); got != c.want {
				t.Fatalf("accountHolds = %v; want %v", got, c.want)
			}
		})
	}
}

func TestMayManageLinks(t *testing.T) {
	const self = 900
	now := time.Now().Unix()
	owned := static("wiki.example.test", grant.ModeLink, 8081)
	owned.Account = &grant.Account{Name: "svc", UID: 1001}
	g := &grant.Grant{Expires: now + 3600, Entries: []grant.Entry{
		static("app.example.test", grant.ModeOpen, 8080),
		static("bare.example.test", grant.ModeLink, 8082),
		owned,
	}}
	expired := &grant.Grant{Expires: now, Entries: g.Entries}
	moved := "root:x:0:0::/:/bin/sh\nnewcomer:x:1001:1001::/:/bin/sh\n"
	for _, c := range []struct {
		name   string
		g      *grant.Grant
		n      string
		caller uint32
		passwd string
		want   linkVerdict
		manage bool // listing or revoking, not making
	}{
		// Proves SPEC §6: root may make links for a link name.
		{"root", g, "wiki.example.test", 0, passwdSample, linkAllowed, false},
		// Proves SPEC §6: blue's own account may make links for a link name.
		{"blue's own", g, "wiki.example.test", self, passwdSample, linkAllowed, false},
		// Proves SPEC §6: the name's account may make links for it.
		{"owner", g, "wiki.example.test", 1001, passwdSample, linkAllowed, false},
		// Proves SPEC §6: the owner's number is refused when the account file gives it to another name.
		{"owner number, other name", g, "wiki.example.test", 1001, moved, linkAccountMoved, false},
		// Proves SPEC §6: the owner's number is refused when the account file cannot be read.
		{"owner, no account file", g, "wiki.example.test", 1001, "", linkAccountMoved, false},
		// Proves SPEC §6: a bystander is told only that it may not.
		{"bystander", g, "wiki.example.test", 1002, passwdSample, linkNotAllowed, false},
		// Proves SPEC §6: a link name with no account can have links made only by root and blue's own account.
		{"no account, bystander", g, "bare.example.test", 1001, passwdSample, linkNotAllowed, false},
		// Proves SPEC §6: root may make links for a link name with no account.
		{"no account, root", g, "bare.example.test", 0, passwdSample, linkAllowed, false},
		// Proves SPEC §6: an open name has no links; root is told so.
		{"open name, root", g, "app.example.test", 0, passwdSample, linkNotLinkName, false},
		// Proves SPEC §6: an open name has no links; a bystander is told only that it may not.
		{"open name, bystander", g, "app.example.test", 1001, passwdSample, linkNotAllowed, false},
		// Proves SPEC §6: an unknown name; blue's own account is told it is not a link name in force.
		{"unknown, blue's own", g, "nope.example.test", self, passwdSample, linkNotLinkName, false},
		// Proves SPEC §6: an unknown name; anyone else is told only that it may not.
		{"unknown, bystander", g, "nope.example.test", 1002, passwdSample, linkNotAllowed, false},
		// Proves SPEC §6: a name whose grant has expired is not a link name in force, even for its owner.
		{"expired, owner", expired, "wiki.example.test", 1001, passwdSample, linkNotAllowed, false},
		// Proves SPEC §6: a name whose grant has expired is not a link name in force; root is told so.
		{"expired, root", expired, "wiki.example.test", 0, passwdSample, linkNotLinkName, false},
		// Proves SPEC §6: with no grant at all, nothing is a link name in force.
		{"no grant", nil, "wiki.example.test", 1001, passwdSample, linkNotAllowed, false},
		// Proves SPEC §6: the owner may list and revoke the links of a name of the grant last accepted when that grant has expired.
		{"expired, owner manages", expired, "wiki.example.test", 1001, passwdSample, linkAllowed, true},
		// Proves SPEC §6: root may list and revoke the links of a name of the grant last accepted when that grant has expired.
		{"expired, root manages", expired, "wiki.example.test", 0, passwdSample, linkAllowed, true},
		// Proves SPEC §6: a bystander may not list or revoke links under an expired grant either.
		{"expired, bystander manages", expired, "wiki.example.test", 1002, passwdSample, linkNotAllowed, true},
		// Proves SPEC §6: the owner's number moved is refused when managing too.
		{"expired, moved owner manages", expired, "wiki.example.test", 1001, moved, linkAccountMoved, true},
		// Proves SPEC §6: an open name of an expired grant has no links to manage; root is told so.
		{"expired, open name, root manages", expired, "app.example.test", 0, passwdSample, linkNotLinkName, true},
		// Proves SPEC §6: with no grant at all, there is nothing to manage.
		{"no grant, root manages", nil, "wiki.example.test", 0, passwdSample, linkNotLinkName, true},
		// Proves SPEC §6: a grant in force is managed as it is made under.
		{"owner manages", g, "wiki.example.test", 1001, passwdSample, linkAllowed, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			read := 0
			accounts := func() []byte { read++; return []byte(c.passwd) }
			got, _ := mayManageLinks(c.g, now, mustName(t, c.n), c.caller, self, accounts, !c.manage)
			if got != c.want {
				t.Fatalf("verdict %v; want %v", got, c.want)
			}
			// The account file is read only when the caller has the
			// owner's number.
			if c.caller != 1001 && read != 0 {
				t.Fatalf("account file read %d times for a caller that is not the owner's number", read)
			}
		})
	}
}
