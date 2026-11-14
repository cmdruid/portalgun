package admin

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/cmdruid/portalgun/internal/names"
	"github.com/cmdruid/portalgun/internal/push"
)

// Proves SPEC §9: the exec transport runs the system's ssh with exactly the fixed options, no configuration file among them, the file on standard input and the answer from standard output.
func TestExecTransport(t *testing.T) {
	work := t.TempDir()
	script := filepath.Join(work, "fakessh")
	body := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > " + work + "/args\n" +
		"env > " + work + "/env\n" +
		"cat > " + work + "/stdin\n" +
		"printf ANSWER\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PORTALGUN_TEST_SECRET", "x")
	tr := ExecTransport{SSH: script, Dir: "/adm"}
	held := push.FileHash([]byte("a statement"))
	out, err := tr.Push(context.Background(), "red@example.test", held, []byte("the file"))
	if err != nil || string(out) != "ANSWER" {
		t.Fatalf("%q %v", out, err)
	}
	args, _ := os.ReadFile(filepath.Join(work, "args"))
	want := strings.Join([]string{
		"-T", "-F", "none", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile=/adm/known_hosts", "-o", "IdentityFile=/adm/keys/ssh",
		"-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=15", "--", "red@example.test", "push", held,
	}, "\n") + "\n"
	if string(args) != want {
		t.Fatalf("arguments:\n%s", args)
	}
	// Proves SPEC §10: the remote command is two words, which SSH joins with one space into exactly what the locked account accepts.
	list := strings.Split(strings.TrimSuffix(string(args), "\n"), "\n")
	remote := strings.Join(list[slices.Index(list, "red@example.test")+1:], " ")
	if c, err := push.ParseCommand(remote); err != nil || c != (push.Command{Name: push.CommandPush, Expect: held}) {
		t.Fatalf("remote command %q: %v", remote, err)
	}
	for _, e := range []string{push.ExpectNone, push.ExpectAny} {
		if _, err := tr.Push(context.Background(), "red@example.test", e, []byte("the file")); err != nil {
			t.Fatal(err)
		}
		if args, _ := os.ReadFile(filepath.Join(work, "args")); !strings.HasSuffix(string(args), "--\nred@example.test\npush\n"+e+"\n") {
			t.Fatalf("%s: arguments:\n%s", e, args)
		}
	}
	// Proves SPEC §10: the admin names nothing but a statement's hash, none or any: anything else runs nothing.
	_ = os.Remove(filepath.Join(work, "args"))
	for _, e := range []string{"", "push", "NONE", "none; id", held + "A", held[1:]} {
		if _, err := tr.Push(context.Background(), "red@example.test", e, []byte("the file")); err == nil {
			t.Errorf("%q was sent", e)
		}
	}
	if _, err := os.Stat(filepath.Join(work, "args")); !os.IsNotExist(err) {
		t.Fatal("the program was run for an expectation not in its form")
	}
	if in, _ := os.ReadFile(filepath.Join(work, "stdin")); string(in) != "the file" {
		t.Fatalf("stdin %q", in)
	}
	if env, _ := os.ReadFile(filepath.Join(work, "env")); strings.Contains(string(env), "PORTALGUN_TEST_SECRET") {
		t.Fatal("the environment was not cleared")
	}
}

// Proves SPEC §9: the exec transport asks for status with the same fixed options, the word status, nothing on standard input, and reads at most push.MaxStatus+1 bytes.
func TestExecTransportStatus(t *testing.T) {
	work := t.TempDir()
	script := filepath.Join(work, "fakessh")
	body := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + work + "/args\ncat > " + work + "/stdin\nprintf STATUS\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := ExecTransport{SSH: script, Dir: "/adm"}.Status(context.Background(), "red@example.test")
	if err != nil || string(out) != "STATUS" {
		t.Fatalf("%q %v", out, err)
	}
	args, _ := os.ReadFile(filepath.Join(work, "args"))
	if !strings.HasSuffix(string(args), "--\nred@example.test\nstatus\n") || !strings.Contains(string(args), "UserKnownHostsFile=/adm/known_hosts") {
		t.Fatalf("arguments:\n%s", args)
	}
	if in, _ := os.ReadFile(filepath.Join(work, "stdin")); len(in) != 0 {
		t.Fatalf("stdin %q", in)
	}
	big := filepath.Join(work, "bigssh")
	if err := os.WriteFile(big, []byte("#!/bin/sh\nhead -c 17000000 /dev/zero\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := (ExecTransport{SSH: big, Dir: "/adm"}).Status(context.Background(), "d"); err != nil || len(out) != push.MaxStatus+1 {
		t.Fatalf("oversize: %d %v", len(out), err)
	}
}

// Proves SPEC §9: an ssh program that cannot connect is an error, one that fails otherwise is judged by what it wrote, and an answer longer than the limit is cut.
func TestExecTransportExits(t *testing.T) {
	run := func(body string) ([]byte, error) {
		script := filepath.Join(t.TempDir(), "ssh")
		if err := os.WriteFile(script, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
		return ExecTransport{SSH: script, Dir: t.TempDir()}.Push(context.Background(), "d", push.ExpectNone, []byte("f"))
	}
	if _, err := run("exit 255\n"); err == nil {
		t.Error("exit 255 must be an error")
	}
	out1, err1 := run("exit 1\n")
	if err1 != nil || len(out1) != 0 {
		t.Errorf("exit 1: %q %v", out1, err1)
	}
	out, err := run("head -c 100000 /dev/zero\n")
	if err != nil || len(out) != push.MaxAnswer+1 {
		t.Errorf("oversize: %d %v", len(out), err)
	}
	if _, err := (ExecTransport{SSH: "/nonexistent/ssh"}).Push(context.Background(), "d", push.ExpectNone, nil); err == nil {
		t.Error("missing program must be an error")
	}
}

// dohServer serves answers made by fn, over TLS, and returns a client for it.
func dohServer(t *testing.T, fn func(q *dns.Msg, w http.ResponseWriter)) *DoH {
	t.Helper()
	// As a public resolver does, the server speaks HTTP/2 and answers
	// anything older with 505 (found against the real one, 2026-11-12).
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor < 2 {
			http.Error(w, "version", http.StatusHTTPVersionNotSupported)
			return
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad", 400)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var q dns.Msg
		if q.Unpack(b) != nil {
			http.Error(w, "bad", 400)
			return
		}
		fn(&q, w)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	d, err := NewDoH(srv.URL, pool)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func reply(w http.ResponseWriter, m *dns.Msg) {
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(b)
}

// answerTo is a validating resolver's answer: it vouches for it (AD) when it
// was asked to.
func answerTo(q *dns.Msg, rcode int, rrs ...dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.AuthenticatedData = q.AuthenticatedData
	m.Rcode = rcode
	m.Answer = rrs
	return m
}

func mustName(t *testing.T, s string) names.Name {
	t.Helper()
	n, err := names.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Proves SPEC §9: the DoH client reads address and CAA records owned by the name and nothing else.
func TestDoHAnswers(t *testing.T) {
	d := dohServer(t, func(q *dns.Msg, w http.ResponseWriter) {
		name := q.Question[0].Name
		switch q.Question[0].Qtype {
		case dns.TypeA:
			reply(w, answerTo(q, dns.RcodeSuccess,
				&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: []byte{192, 0, 2, 1}},
				// not owned by the name: ignored
				&dns.A{Hdr: dns.RR_Header{Name: "other.example.test.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: []byte{192, 0, 2, 9}}))
		case dns.TypeAAAA:
			reply(w, answerTo(q, dns.RcodeSuccess))
		case dns.TypeCAA:
			reply(w, answerTo(q, dns.RcodeSuccess,
				&dns.CAA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCAA, Class: dns.ClassINET}, Flag: 0, Tag: "issue", Value: "ca.example.test"}))
		}
	})
	n := mustName(t, "app.example.test")
	a, err := d.Addresses(context.Background(), n)
	if err != nil || len(a) != 1 || a[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("%v %v", a, err)
	}
	c, err := d.CAA(context.Background(), n)
	if err != nil || len(c) != 1 || c[0] != (CAARecord{0, "issue", "ca.example.test"}) {
		t.Fatalf("%v %v", c, err)
	}
}

// Proves SPEC §9: the DoH client reads a zone's name servers and DS records, sorted and without repeats, a DS record as four fields with the digest in upper-case hex, and ignores records the zone does not own.
func TestDoHNameServersAndDS(t *testing.T) {
	d := dohServer(t, func(q *dns.Msg, w http.ResponseWriter) {
		name := q.Question[0].Name
		switch q.Question[0].Qtype {
		case dns.TypeNS:
			hdr := dns.RR_Header{Name: name, Rrtype: dns.TypeNS, Class: dns.ClassINET}
			reply(w, answerTo(q, dns.RcodeSuccess,
				&dns.NS{Hdr: hdr, Ns: "NS2.example.test."}, &dns.NS{Hdr: hdr, Ns: "ns1.example.test."},
				&dns.NS{Hdr: hdr, Ns: "ns1.example.test."},
				&dns.NS{Hdr: dns.RR_Header{Name: "other.example.test.", Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "ns9.example.test."}))
		case dns.TypeDS:
			hdr := dns.RR_Header{Name: name, Rrtype: dns.TypeDS, Class: dns.ClassINET}
			reply(w, answerTo(q, dns.RcodeSuccess,
				&dns.DS{Hdr: hdr, KeyTag: 20326, Algorithm: 8, DigestType: 2, Digest: "e06d44b80b8f1d39"},
				&dns.DS{Hdr: hdr, KeyTag: 1234, Algorithm: 13, DigestType: 2, Digest: "ABCDEF"},
				&dns.DS{Hdr: hdr, KeyTag: 1234, Algorithm: 13, DigestType: 2, Digest: "abcdef"}))
		}
	})
	z := mustName(t, "example.test")
	ns, err := d.NameServers(context.Background(), z)
	if err != nil || len(ns) != 2 || ns[0].String() != "ns1.example.test" || ns[1].String() != "ns2.example.test" {
		t.Fatalf("%v %v", ns, err)
	}
	ds, err := d.DS(context.Background(), z)
	want := []string{"1234 13 2 ABCDEF", "20326 8 2 E06D44B80B8F1D39"}
	if err != nil || !slices.Equal(ds, want) {
		t.Fatalf("%q %v", ds, err)
	}
}

// Proves SPEC §9: a name server that is not a valid name makes the lookup fail, and a zone with no records gives an empty list.
func TestDoHNameServersInvalid(t *testing.T) {
	d := dohServer(t, func(q *dns.Msg, w http.ResponseWriter) {
		if q.Question[0].Qtype == dns.TypeNS {
			reply(w, answerTo(q, dns.RcodeSuccess, &dns.NS{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "bad name!."}))
			return
		}
		reply(w, answerTo(q, dns.RcodeSuccess))
	})
	z := mustName(t, "example.test")
	if _, err := d.NameServers(context.Background(), z); !errors.Is(err, ErrLookup) {
		t.Errorf("NS: %v", err)
	}
	if ds, err := d.DS(context.Background(), z); err != nil || len(ds) != 0 {
		t.Errorf("DS: %v %v", ds, err)
	}
}

// Proves SPEC §9: the DoH client reports a name error, an alias, a wrong question, an oversize answer and a failing server each as its own fixed error.
func TestDoHFailures(t *testing.T) {
	n := mustName(t, "app.example.test")
	rows := []struct {
		name string
		fn   func(q *dns.Msg, w http.ResponseWriter)
		want error
	}{
		// Proves SPEC §9: a name error is "no such name".
		{"name error", func(q *dns.Msg, w http.ResponseWriter) { reply(w, answerTo(q, dns.RcodeNameError)) }, ErrNoSuchName},
		// Proves SPEC §9: a server failure code is a failed lookup.
		{"servfail", func(q *dns.Msg, w http.ResponseWriter) { reply(w, answerTo(q, dns.RcodeServerFailure)) }, ErrLookup},
		// Proves SPEC §9: an answer holding a CNAME for the name is reported as an alias.
		{"cname", func(q *dns.Msg, w http.ResponseWriter) {
			reply(w, answerTo(q, dns.RcodeSuccess, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET},
				Target: "elsewhere.example.test."}))
		}, ErrAlias},
		// Proves SPEC §9: an answer to another question is a failed lookup.
		{"wrong question", func(q *dns.Msg, w http.ResponseWriter) {
			q2 := q.Copy()
			q2.Question[0].Name = "other.example.test."
			reply(w, answerTo(q2, dns.RcodeSuccess))
		}, ErrLookup},
		// Proves SPEC §9: an answer of another type of question is a failed lookup.
		{"wrong type", func(q *dns.Msg, w http.ResponseWriter) {
			q2 := q.Copy()
			q2.Question[0].Qtype = dns.TypeTXT
			reply(w, answerTo(q2, dns.RcodeSuccess))
		}, ErrLookup},
		// Proves SPEC §9: an answer that is not a response is a failed lookup.
		{"not a response", func(q *dns.Msg, w http.ResponseWriter) {
			m := answerTo(q, dns.RcodeSuccess)
			m.Response = false
			reply(w, m)
		}, ErrLookup},
		// Proves SPEC §9: an answer larger than 64 kB is a failed lookup.
		{"oversize", func(q *dns.Msg, w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write(make([]byte, 70_000))
		}, ErrLookup},
		// Proves SPEC §8: an answer the resolver does not vouch for (no AD bit) is refused as not validated.
		{"not validated", func(q *dns.Msg, w http.ResponseWriter) {
			m := answerTo(q, dns.RcodeSuccess)
			m.AuthenticatedData = false
			reply(w, m)
		}, ErrNotValidated},
		// Proves SPEC §8: a name error the resolver does not vouch for is refused as not validated.
		{"name error not validated", func(q *dns.Msg, w http.ResponseWriter) {
			m := answerTo(q, dns.RcodeNameError)
			m.AuthenticatedData = false
			reply(w, m)
		}, ErrNotValidated},
		// Proves SPEC §9: a truncated answer is a failed lookup: it could leave out a second CAA record.
		{"truncated", func(q *dns.Msg, w http.ResponseWriter) {
			m := answerTo(q, dns.RcodeSuccess)
			m.Truncated = true
			reply(w, m)
		}, ErrLookup},
		// Proves SPEC §9: an HTTP error is a failed lookup.
		{"http error", func(q *dns.Msg, w http.ResponseWriter) { http.Error(w, "no", 500) }, ErrLookup},
		// Proves SPEC §9: a redirect is not followed.
		{"redirect", func(q *dns.Msg, w http.ResponseWriter) {
			http.Redirect(w, &http.Request{}, "https://example.test/", http.StatusFound)
		}, ErrLookup},
		// Proves SPEC §9: bytes that are not a DNS message are a failed lookup.
		{"garbage", func(q *dns.Msg, w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/dns-message")
			w.Write([]byte("garbage"))
		}, ErrLookup},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			d := dohServer(t, row.fn)
			if _, err := d.Addresses(context.Background(), n); !errors.Is(err, row.want) {
				t.Errorf("Addresses: %v", err)
			}
			if _, err := d.CAA(context.Background(), n); !errors.Is(err, row.want) {
				t.Errorf("CAA: %v", err)
			}
			if _, err := d.NameServers(context.Background(), n); !errors.Is(err, row.want) {
				t.Errorf("NameServers: %v", err)
			}
			if _, err := d.DS(context.Background(), n); !errors.Is(err, row.want) {
				t.Errorf("DS: %v", err)
			}
		})
	}
}

// Proves SPEC §9: the resolver is asked only over https, and an untrusted certificate is a failed lookup.
func TestDoHHTTPSOnly(t *testing.T) {
	if _, err := NewDoH("http://dns.example.test/dns-query", nil); err == nil {
		t.Error("http accepted")
	}
	if _, err := NewDoH("::bad", nil); err == nil {
		t.Error("bad address accepted")
	}
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	d, err := NewDoH(srv.URL, nil) // system roots do not trust the test server
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CAA(context.Background(), mustName(t, "app.example.test")); !errors.Is(err, ErrLookup) {
		t.Errorf("untrusted certificate: %v", err)
	}
}

// Proves SPEC §8: the challenge name's name servers are taken without the resolver's vouching, since the name is delegated to red and no signed zone holds red's answer; every other lookup still needs it.
func TestDoHChallengeNameServersUnvouched(t *testing.T) {
	d := dohServer(t, func(q *dns.Msg, w http.ResponseWriter) {
		name := q.Question[0].Name
		m := answerTo(q, dns.RcodeSuccess,
			&dns.NS{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "tunnel.example.test."})
		m.AuthenticatedData = false
		reply(w, m)
	})
	base := mustName(t, "w.example.test")
	ns, err := d.ChallengeNameServers(context.Background(), base)
	if err != nil || len(ns) != 1 || ns[0].String() != "tunnel.example.test" {
		t.Fatalf("the delegation, not vouched for: %v %v", ns, err)
	}
	if _, err := d.NameServers(context.Background(), mustName(t, "example.test")); !errors.Is(err, ErrNotValidated) {
		t.Fatalf("a zone's name servers, not vouched for: %v", err)
	}
}
