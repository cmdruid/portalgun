package admin

import (
	"slices"
	"strings"
	"testing"

	"github.com/cmdruid/portalgun/internal/grant"
	"github.com/cmdruid/portalgun/internal/registry"
)

const (
	jNow  = int64(1_800_000_000)
	jDay  = int64(86_400)
	jLife = 30 * jDay
)

// healthy is facts that give no finding: one red, one machine, one name.
func healthy() checkFacts {
	ns := []string{"ns1.example.test", "ns2.example.test"}
	ds := []string{"12345 13 2 ABCD"}
	rep := &grant.Report{
		Format: 1, PortalKey: "key", Time: jNow - 10, StateCreated: 1_700_000_000,
		Grant:        &grant.Held{Serial: 7, Hash: "grant-hash"},
		Statement:    &grant.Held{Serial: 6, Hash: "statement-hash"},
		Certificates: []grant.Certificate{{Name: "app.example.test", NotAfter: jNow + 30*jDay}},
	}
	return checkFacts{Now: jNow, Reds: []redFacts{{
		Name: "r1", Zone: "example.test",
		LastPush:    registry.Push{Attempted: true, Outcome: registry.OutcomeAccepted},
		Statements:  []registry.Issued{{Held: grant.Held{Serial: 6, Hash: "statement-hash"}, Signed: jNow - 100, Expires: jNow - 100 + jLife}},
		NameServers: ns, DS: ds, NSFound: slices.Clone(ns), DSFound: slices.Clone(ds),
		CAA: []CAARecord{{Tag: "issue", Value: ";"}},
		Blues: []blueFacts{{
			Name: "b1", Added: jNow - 10*jDay,
			Issued:        []registry.Issued{{Held: grant.Held{Serial: 7, Hash: "grant-hash"}, Signed: jNow - 100, Expires: jNow - 100 + jLife}},
			ExpectedInRed: true, Entry: true, Connected: true, LastConnected: jNow - 5,
			Report: rep, HasMemory: true,
			Memory: registry.CheckMemory{StateCreated: 1_700_000_000, At: jNow - 3600},
			Names:  []nameFacts{{Name: "app.example.test", Active: jNow - 10*jDay}},
		}},
	}}}
}

func TestJudgeFindings(t *testing.T) {
	rows := []struct {
		name string
		mut  func(f *checkFacts)
		want []string
	}{
		// Proves SPEC §9: a healthy system gives no finding.
		{"healthy", func(f *checkFacts) {}, nil},
		// Proves SPEC §9: a red that cannot be read back is a finding.
		{"read failed", func(f *checkFacts) { f.Reds[0].Read = readFailed }, []string{"gateway r1: could not be read back"}},
		// Proves SPEC §9: a status document that is not usable is a finding.
		{"unusable", func(f *checkFacts) { f.Reds[0].Read = readUnusable }, []string{"gateway r1: gave no usable status"}},
		// Proves SPEC §9: a push that is pending is a finding.
		{"pending", func(f *checkFacts) { f.Reds[0].Pending = true }, []string{"gateway r1: a change is pending push"}},
		// Proves SPEC §9: a push that was refused is a finding with red's reason.
		{"refused", func(f *checkFacts) {
			f.Reds[0].LastPush = registry.Push{Attempted: true, Outcome: registry.OutcomeRefused, Detail: "size"}
		}, []string{"gateway r1: the last push was refused, reported [size]"}},
		// Proves SPEC §4: check fails when a push did not go through, pending or not.
		{"unreachable at the last push", func(f *checkFacts) {
			f.Reds[0].LastPush = registry.Push{Attempted: true, Outcome: registry.OutcomeUnreachable, Detail: "unreachable"}
		}, []string{"gateway r1: the last push did not go through"}},
		// Proves SPEC §4: no usable answer to the last push is a push that did not go through.
		{"no answer at the last push", func(f *checkFacts) {
			f.Reds[0].LastPush = registry.Push{Attempted: true, Outcome: registry.OutcomeNoAnswer, Detail: "no answer"}
		}, []string{"gateway r1: the last push did not go through"}},
		// Proves SPEC §9: a zone whose CAA records are not the single record forbidding all issuance is a finding (an authority allowed).
		{"zone CAA allows", func(f *checkFacts) { f.Reds[0].CAA = []CAARecord{{Tag: "issue", Value: "ca.example.test"}} },
			[]string{"zone example.test: the CAA records are not the single record that forbids all issuance"}},
		// Proves SPEC §9: a zone with a second CAA record, or none, or a parameter, or a flag, or another tag, is a finding.
		{"zone CAA two", func(f *checkFacts) { f.Reds[0].CAA = append(f.Reds[0].CAA, CAARecord{Tag: "issuewild", Value: ";"}) },
			[]string{"zone example.test: the CAA records are not the single record that forbids all issuance"}},
		{"zone CAA none", func(f *checkFacts) { f.Reds[0].CAA = nil },
			[]string{"zone example.test: the CAA records are not the single record that forbids all issuance"}},
		{"zone CAA parameter", func(f *checkFacts) { f.Reds[0].CAA[0].Value = "; accounturi=x" },
			[]string{"zone example.test: the CAA records are not the single record that forbids all issuance"}},
		{"zone CAA flag", func(f *checkFacts) { f.Reds[0].CAA[0].Flag = 128 },
			[]string{"zone example.test: the CAA records are not the single record that forbids all issuance"}},
		{"zone CAA tag", func(f *checkFacts) { f.Reds[0].CAA[0].Tag = "issuewild" },
			[]string{"zone example.test: the CAA records are not the single record that forbids all issuance"}},
		// Proves SPEC §9: a zone's CAA lookup that failed is a finding.
		{"zone CAA lookup", func(f *checkFacts) { f.Reds[0].CAAFailed = true },
			[]string{"zone example.test: the CAA records could not be looked up"}},
		// Proves SPEC §9: name servers that are not the recorded ones are a finding.
		{"name servers", func(f *checkFacts) { f.Reds[0].NSFound = []string{"ns1.example.test", "ns9.example.test"} },
			[]string{"zone example.test: the name servers are not the ones recorded"}},
		// Proves SPEC §9: a name server lookup that failed is a finding.
		{"name server lookup", func(f *checkFacts) { f.Reds[0].NSFailed = true },
			[]string{"zone example.test: the name servers could not be looked up"}},
		// Proves SPEC §9: DS records that are not the recorded ones, or are gone, are a finding.
		{"DS gone", func(f *checkFacts) { f.Reds[0].DSFound = nil },
			[]string{"zone example.test: the DS records are not the ones recorded"}},
		// Proves SPEC §9: a DS lookup that failed is a finding.
		{"DS lookup", func(f *checkFacts) { f.Reds[0].DSFailed = true },
			[]string{"zone example.test: the DS records could not be looked up"}},
		// Proves SPEC §9: a zone with nothing recorded is a finding of its own.
		{"nothing recorded", func(f *checkFacts) {
			f.Reds[0].NameServers, f.Reds[0].DS = nil, nil
		}, []string{"zone example.test: no name servers and DS records are recorded"}},
		// Proves SPEC §9: a report that red relayed and that is not the machine's is a finding.
		{"relay bad", func(f *checkFacts) { f.Reds[0].Blues[0].RelayBad = true },
			[]string{"machine b1: the gateway relayed something that is not this machine's report"}},
		// Proves SPEC §9: a report older than one already seen is a finding.
		{"relay old", func(f *checkFacts) { f.Reds[0].Blues[0].RelayOld = true },
			[]string{"machine b1: the gateway relayed a report older than one already seen"}},
		// Proves SPEC §9: a machine whose grant red took but that has no entry in red's status is a finding.
		{"no entry", func(f *checkFacts) { f.Reds[0].Blues[0].Entry = false },
			[]string{"machine b1: the gateway's status has no entry for this machine, though its grant was accepted"}},
		// Proves SPEC §9: nothing is judged from red for its machines when red could not be read.
		{"no entry, red unreadable", func(f *checkFacts) {
			f.Reds[0].Read = readFailed
			f.Reds[0].Blues[0].Entry = false
		}, []string{"gateway r1: could not be read back"}},
		// Proves SPEC §9: a machine with no report that was paired more than a day ago is a finding.
		{"no report, old pairing", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report = nil
			f.Reds[0].Blues[0].Added = jNow - jDay - 1
		}, []string{"machine b1: has no report and was paired more than a day ago"}},
		// Proves SPEC §9: a machine paired less than a day ago needs no report yet.
		{"no report, new pairing", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report = nil
			f.Reds[0].Blues[0].Added = jNow - jDay
		}, nil},
		// Proves SPEC §9: a machine whose pairing time was not recorded and has no report is a finding.
		{"no report, pairing unknown", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report = nil
			f.Reds[0].Blues[0].Added = 0
		}, []string{"machine b1: has no report and was paired more than a day ago"}},
		// Proves SPEC §9: a newest report more than a day old is a finding.
		{"stale", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Time = jNow - jDay - 1 },
			[]string{"machine b1: its newest report is more than a day old"}},
		// Proves SPEC §9: a report exactly a day old is not stale.
		{"a day old", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Time = jNow - jDay }, nil},
		// Proves SPEC §9: a report dated more than two minutes ahead is a finding.
		{"ahead", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Time = jNow + 121 },
			[]string{"machine b1: its newest report is dated ahead of the admin's clock: its clock is ahead, or the admin's is behind"}},
		// Proves SPEC §9: a report dated exactly two minutes ahead is not a finding.
		{"two minutes ahead", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Time = jNow + 120 }, nil},
		// Proves SPEC §4: a grant the registry never issued fails check whatever its serial number.
		{"grant never issued", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Grant.Hash = "other" },
			[]string{"machine b1: holds a grant the registry never issued"}},
		// Proves SPEC §9: with nothing issued yet for the machine there is nothing to hold it to.
		{"nothing issued", func(f *checkFacts) {
			f.Reds[0].Blues[0].Issued = nil
			f.Reds[0].Statements = nil
			f.Reds[0].Blues[0].Report.Grant.Hash = "other"
		}, nil},
		// Proves SPEC §6 ("Proposed for phase N", N-42): a machine whose newest report holds a grant issued but not the newest, more than an hour after the newest was signed, has not taken it.
		{"older grant, 3601 s", func(f *checkFacts) { olderGrant(f, 3601) },
			[]string{"machine b1: has not taken its newest grant"}},
		// Proves SPEC §6 ("Proposed for phase N", N-42): within the hour after the newest grant's signing it is not held against the machine.
		{"older grant, 3600 s", func(f *checkFacts) { olderGrant(f, 3600) }, nil},
		// Proves SPEC §6 ("Proposed for phase N", N-42): the hour is counted by the admin's clock, not by the report's time: a machine that stopped reporting before the newest grant has not taken it.
		{"older grant, report made before it", func(f *checkFacts) {
			olderGrant(f, 3601)
			f.Reds[0].Blues[0].Report.Time = f.Reds[0].Blues[0].Issued[0].Signed - 60
		}, []string{"machine b1: has not taken its newest grant"}},
		// Proves SPEC §9: a report that holds no grant is judged against the newest grant the same way.
		{"no grant held", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report.Grant = nil
			f.Reds[0].Blues[0].Issued[0].Signed = jNow - 3601
		},
			[]string{"machine b1: has not taken its newest grant"}},
		// Proves SPEC §6 ("Proposed for phase N", N-42): a machine whose newest grant was signed more than 26 hours ago is a finding of its own.
		{"no grant signed for 26 hours", func(f *checkFacts) {
			f.Reds[0].Blues[0].Issued[0].Signed = jNow - 26*3600 - 1
		}, []string{"machine b1: no grant has been signed for it for more than 26 hours; is portalgun-push.timer running?"}},
		// Proves SPEC §6 ("Proposed for phase N", N-42): a grant signed exactly 26 hours ago is not.
		{"a grant signed 26 hours ago", func(f *checkFacts) {
			f.Reds[0].Blues[0].Issued[0].Signed = jNow - 26*3600
		}, nil},
		// Proves SPEC §9: a statement the registry never issued is a finding.
		{"statement never issued", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Statement.Hash = "other" },
			[]string{"machine b1: holds a tunnel statement the registry never issued"}},
		// Proves SPEC §6 ("Proposed for phase N", N-42): a statement issued but not the newest is judged by the same hour.
		{"older statement", func(f *checkFacts) {
			f.Reds[0].Statements = []registry.Issued{
				{Held: grant.Held{Serial: 9, Hash: "newer"}, Signed: jNow - 3601, Expires: jNow + jLife},
				{Held: grant.Held{Serial: 6, Hash: "statement-hash"}, Signed: jNow - 5000, Expires: jNow + jLife},
			}
		}, []string{"machine b1: has not taken its newest tunnel statement"}},
		// Proves SPEC §9: a report that holds no statement is judged against the newest.
		{"no statement held", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report.Statement = nil
			f.Reds[0].Statements[0].Signed = jNow - 3601
		},
			[]string{"machine b1: has not taken its newest tunnel statement"}},
		// Proves SPEC §9: a grant past half its life is a finding.
		{"half life", func(f *checkFacts) {
			f.Reds[0].Blues[0].Issued[0].Signed = jNow - jLife/2 - 1
			f.Reds[0].Blues[0].Issued[0].Expires = jNow + jLife/2 - 1
		}, []string{"machine b1: no grant has been signed for it for more than 26 hours; is portalgun-push.timer running?",
			"machine b1: its grant is past half its life"}},
		// Proves SPEC §9: a rise in the count of refusals is a finding.
		{"refusals rose", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Counts.GrantsRefused = 1 },
			[]string{"machine b1: counts have risen since the last check: refusals"}},
		// Proves SPEC §9: a rise in displacements and alarms is one finding naming both.
		{"displacements and alarms rose", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report.Counts.Displacements = 2
			f.Reds[0].Blues[0].Report.Counts.Alarms = 1
		}, []string{"machine b1: counts have risen since the last check: displacements, alarms"}},
		// Proves SPEC §9: a count that has not risen since check last looked is no finding.
		{"counts same", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report.Counts.Alarms = 4
			f.Reds[0].Blues[0].Memory.Alarms = 4
		}, nil},
		// Proves SPEC §9: a state creation time other than the one seen before is a finding.
		{"new state", func(f *checkFacts) { f.Reds[0].Blues[0].Report.StateCreated = 1_750_000_000 },
			[]string{"machine b1: has new state"}},
		// Proves SPEC §9: a state creation time never seen before is not a finding.
		{"state first seen", func(f *checkFacts) {
			f.Reds[0].Blues[0].HasMemory = false
			f.Reds[0].Blues[0].Memory = registry.CheckMemory{}
		}, nil},
		// Proves SPEC §9: a rise in red's count of displacements is a finding.
		{"red displaced rose", func(f *checkFacts) { f.Reds[0].Blues[0].Displaced = 3 },
			[]string{"machine b1: the gateway says second tunnels have displaced it more often since the last check"}},
		// Proves SPEC §9: a lower displaced count means red restarted and is not a finding.
		{"red displaced lower", func(f *checkFacts) {
			f.Reds[0].Blues[0].Displaced = 1
			f.Reds[0].Blues[0].Memory.RedDisplaced = 5
		}, nil},
		// Proves SPEC §9: red saying a machine has been disconnected for more than three days is a finding.
		{"disconnected", func(f *checkFacts) {
			b := &f.Reds[0].Blues[0]
			b.Connected, b.LastConnected = false, jNow-3*jDay-1
		}, []string{"machine b1: the gateway says it has been disconnected for more than three days"}},
		// Proves SPEC §9: a machine disconnected for less than three days is not a finding.
		{"disconnected briefly", func(f *checkFacts) {
			b := &f.Reds[0].Blues[0]
			b.Connected, b.LastConnected = false, jNow-3*jDay
		}, nil},
		// Proves SPEC §9: a machine added more than three days ago that red has never seen connected is a finding.
		{"never connected", func(f *checkFacts) {
			b := &f.Reds[0].Blues[0]
			b.Connected, b.LastConnected, b.Added = false, 0, jNow-3*jDay-1
		}, []string{"machine b1: the gateway says it has been disconnected for more than three days"}},
		// Proves SPEC §9: a machine added less than three days ago that red has never seen is not a finding yet.
		{"never connected, new", func(f *checkFacts) {
			b := &f.Reds[0].Blues[0]
			b.Connected, b.LastConnected, b.Added = false, 0, jNow-3*jDay
		}, nil},
		// Proves SPEC §9: a grant red left out at the last accepted push is a finding with red's reason.
		{"left out", func(f *checkFacts) {
			b := &f.Reds[0].Blues[0]
			b.LeftOutNow, b.LeftOut, b.ExpectedInRed = true, "signature", false
		}, []string{"machine b1: the gateway left its grant out of the last accepted push, reported [signature]"}},
		// Proves SPEC §9: a certificate with less than two days left is a finding that names it.
		{"certificate near expiry", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Certificates[0].NotAfter = jNow + 172_799 },
			[]string{"machine b1: the certificate for app.example.test has less than two days left"}},
		// Proves SPEC §9: a certificate with exactly two days left, or none yet, is not a finding.
		{"certificate two days", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report.Certificates = []grant.Certificate{
				{Name: "app.example.test", NotAfter: jNow + 172_800}, {Name: "new.example.test"}}
		}, nil},
		// Proves SPEC §9: three failed attempts in a row are a finding, with the error shown as outside text.
		{"three failures", func(f *checkFacts) {
			c := &f.Reds[0].Blues[0].Report.Certificates[0]
			c.Failures, c.LastError = 3, "no good"
		}, []string{"machine b1: the certificate for app.example.test has failed three attempts or more in a row, reported [no good]"}},
		// Proves SPEC §9: two failed attempts are not a finding.
		{"two failures", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Certificates[0].Failures = 2 }, nil},
		// Proves SPEC §9: an active name whose records are not the ones printed is a finding that says which check failed.
		{"name records", func(f *checkFacts) { f.Reds[0].Blues[0].Names[0].Failure = msgWrongCAA },
			[]string{"portal app.example.test: " + msgWrongCAA}},
		// Proves SPEC §9: an active name for which the machine's report lists no certificate is a finding.
		{"nothing served", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Certificates = nil },
			[]string{"portal app.example.test: its machine reports no certificate for it"}},
		// Proves SPEC §9: a certificate for another name does not serve this one.
		{"another name's certificate", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Certificates[0].Name = "other.example.test" },
			[]string{"portal app.example.test: its machine reports no certificate for it"}},
		// Proves SPEC §9: a certificate that has expired serves nothing.
		{"expired certificate", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Certificates[0].NotAfter = jNow - 1 },
			[]string{"machine b1: the certificate for app.example.test has less than two days left",
				"portal app.example.test: its machine reports no certificate for it"}},
		// Proves SPEC §9: a certificate with no expiry yet (none obtained) serves nothing.
		{"certificate not obtained", func(f *checkFacts) { f.Reds[0].Blues[0].Report.Certificates[0].NotAfter = 0 },
			[]string{"portal app.example.test: its machine reports no certificate for it"}},
		// Proves SPEC §9: a name active for an hour or less is not yet held to having a certificate.
		{"active for an hour", func(f *checkFacts) {
			f.Reds[0].Blues[0].Names[0].Active = jNow - 3600
			f.Reds[0].Blues[0].Report.Certificates = nil
		}, nil},
		// Proves SPEC §9: a name active for more than an hour is held to having a certificate.
		{"active for longer than an hour", func(f *checkFacts) {
			f.Reds[0].Blues[0].Names[0].Active = jNow - 3601 - 3601
			f.Reds[0].Blues[0].Report.Certificates = nil
		}, []string{"portal app.example.test: its machine reports no certificate for it"}},
		// Proves SPEC §9: a report made within an hour of the name becoming active cannot know the name, and is not held against it.
		{"report from soon after", func(f *checkFacts) {
			f.Reds[0].Blues[0].Names[0].Active = jNow - 2*3600
			f.Reds[0].Blues[0].Report.Time = jNow - 3600
			f.Reds[0].Blues[0].Report.Certificates = nil
		}, nil},
		// Proves SPEC §9: a report made more than an hour after the name became active is held to it.
		{"report from an hour after", func(f *checkFacts) {
			f.Reds[0].Blues[0].Names[0].Active = jNow - 2*3600
			f.Reds[0].Blues[0].Report.Time = jNow - 3600 + 1
			f.Reds[0].Blues[0].Report.Certificates = nil
		}, []string{"portal app.example.test: its machine reports no certificate for it"}},
		// Proves SPEC §9: with no report there is nothing to judge a name's certificate by.
		{"no report", func(f *checkFacts) {
			f.Reds[0].Blues[0].Report = nil
			f.Reds[0].Blues[0].Added = jNow - 3600
		}, nil},
		// Proves SPEC §9: a report relayed dated ahead of the admin's clock is a finding though it was not kept.
		{"relayed ahead", func(f *checkFacts) { f.Reds[0].Blues[0].RelayAhead = true },
			[]string{"machine b1: its newest report is dated ahead of the admin's clock: its clock is ahead, or the admin's is behind"}},
		// Proves SPEC §8 ("A compromised machine"): a machine that reports serving a name the registry gives to another machine is a finding.
		{"served elsewhere", func(f *checkFacts) { f.Reds[0].Blues[0].ServedElsewhere = true },
			[]string{"machine b1: it reports that it serves a name the registry gives to another machine; portalgun status marks it not this machine's"}},
		// Proves SPEC §9: a zone lookup the resolver did not vouch for is a finding of its own, said once.
		{"zone unvouched", func(f *checkFacts) {
			f.Reds[0].NSUnvouched, f.Reds[0].DSUnvouched = true, true
			f.Reds[0].NSFound, f.Reds[0].DSFound = nil, nil
		}, []string{"zone example.test: " + msgUnvouched}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			f := healthy()
			row.mut(&f)
			if got := judgeFindings(f); !slices.Equal(got, row.want) {
				t.Fatalf("findings\n got: %q\nwant: %q", got, row.want)
			}
		})
	}
}

// olderGrant makes the grant the report holds an older one than the newest,
// which was signed secs before the admin's clock; the report is made now.
func olderGrant(f *checkFacts, secs int64) {
	b := &f.Reds[0].Blues[0]
	newest := registry.Issued{Held: grant.Held{Serial: 9, Hash: "newest"}, Signed: jNow - secs, Expires: jNow - secs + jLife}
	b.Issued = []registry.Issued{newest, b.Issued[0]}
	b.Report.Time = jNow
}

// Proves SPEC §9: text from outside is cut to 200 characters, stripped of everything but printable ASCII and put in brackets after the word reported.
// Proves SPEC §6 ("Proposed for phase M"): a value the display rule cuts ends with the marker [cut], and one it does not cut never does past 200 characters.
func TestOutside(t *testing.T) {
	got := outside("bad\x1b[2J\x00line\nbreak\té" + strings.Repeat("x", 300))
	if !strings.HasPrefix(got, "reported [bad[2Jlinebreak") || !strings.HasSuffix(got, "]") {
		t.Fatalf("%q", got)
	}
	inner := got[len("reported [") : len(got)-1]
	if len(inner) != 205 || !strings.HasSuffix(inner, "x[cut]") {
		t.Fatalf("length %d: %q", len(inner), inner)
	}
	if s := shown(strings.Repeat("y", 200)); s != strings.Repeat("y", 200) {
		t.Fatalf("200 characters cut: %q", s)
	}
	if s := shown(strings.Repeat("y", 201)); s != strings.Repeat("y", 200)+"[cut]" {
		t.Fatalf("201 characters: %q", s)
	}
	// A value that looks cut is longer once it is.
	if a, b := shown(strings.Repeat("y", 195)+"[cut]"), shown(strings.Repeat("y", 200)+"[cut]"); a == b {
		t.Fatalf("%q", a)
	}
	for _, c := range got {
		if c < 0x20 || c > 0x7e {
			t.Fatalf("character %q", c)
		}
	}
}

// Proves SPEC §9: the memory check keeps is the report's counts and state time, and red's count when red had an entry; a machine with no report is not remembered.
func TestMemoryAfter(t *testing.T) {
	b := healthy().Reds[0].Blues[0]
	b.Report.Counts = grant.Counts{GrantsRefused: 1, Displacements: 2, Alarms: 3}
	b.Displaced, b.Memory.RedDisplaced = 4, 9
	m, ok := memoryAfter(jNow, b)
	want := registry.CheckMemory{GrantsRefused: 1, Displacements: 2, Alarms: 3, RedDisplaced: 4, StateCreated: 1_700_000_000, At: jNow}
	if !ok || m != want {
		t.Fatalf("%+v %v", m, ok)
	}
	b.Entry = false
	if m, _ := memoryAfter(jNow, b); m.RedDisplaced != 9 {
		t.Fatalf("red's count was not kept: %+v", m)
	}
	b.Report = nil
	if _, ok := memoryAfter(jNow, b); ok {
		t.Fatal("a machine with no report was remembered")
	}
}
