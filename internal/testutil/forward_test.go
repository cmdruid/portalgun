package testutil

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// responderDouble answers every TXT question with one fixed value, over TCP.
func responderDouble(t *testing.T, value string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{value}})
		}
		_ = w.WriteMsg(m)
	})
	var up sync.WaitGroup
	up.Add(1)
	srv := &dns.Server{Listener: ln, Handler: mux, NotifyStartedFunc: up.Done}
	go func() { _ = srv.ActivateAndServe() }()
	up.Wait()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return ln.Addr().String()
}

func askTXT(t *testing.T, server, name string) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeTXT)
	in, _, err := (&dns.Client{Net: "udp", Timeout: 3 * time.Second}).Exchange(q, server)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// Proves SPEC §8: the test authority's resolver holds no TXT record of its
// own; it puts a registered challenge name's TXT question to the responder and
// relays the answer, and answers no other name's TXT question.
func TestForwardTXT(t *testing.T) {
	d, err := StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Stop() })
	const name = "_acme-challenge.w.example.test."
	if got := askTXT(t, d.Addr, name); len(got.Answer) != 0 || got.Rcode != dns.RcodeSuccess {
		t.Fatalf("before registering: %v", got)
	}
	remove := d.ForwardTXT("_ACME-challenge.W.example.test", responderDouble(t, "value-one"))
	got := askTXT(t, d.Addr, name)
	if len(got.Answer) != 1 || got.Answer[0].(*dns.TXT).Txt[0] != "value-one" {
		t.Fatalf("registered: %v", got)
	}
	if got := askTXT(t, d.Addr, "_acme-challenge.other.example.test."); len(got.Answer) != 0 {
		t.Fatalf("an unregistered name was answered: %v", got)
	}
	remove()
	if got := askTXT(t, d.Addr, name); len(got.Answer) != 0 {
		t.Fatalf("after removal: %v", got)
	}
}

// Proves SPEC §8: a registered name whose responder cannot be reached is a
// server failure, not an empty answer.
func TestForwardTXTResponderDown(t *testing.T) {
	d, err := StartDNS()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Stop() })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	d.ForwardTXT("_acme-challenge.w.example.test", dead)
	if got := askTXT(t, d.Addr, "_acme-challenge.w.example.test."); got.Rcode != dns.RcodeServerFailure {
		t.Fatalf("got %v", got)
	}
}
